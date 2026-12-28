# How to read a report

Each run writes a folder in `~/.usvaf/results`: `report.html` to read, `result.json` for programs, and for each Linux server `known-holes-NAME.csv` with every known hole of its packages.
`usvaf report` shows the last result again, `usvaf report RUN` an older one. RUN is the name of its folder.

`usvaf report --since` says what changed since the last run of the same systems.

A report names people, computers and open doors. Treat it like a master key: do not mail it around.

## Read it in this order

1. **Not assessed.** Systems that could not be reached or signed in to. Nothing is known about them, so repair this first.
2. **Who can reach the data that matters.**
3. **What to repair.** The worst first. One entry for each repair, however many places it has.
4. **System by system.** Open ports, what passed, what was not proved.
5. **What this report does not know.** What it takes for granted, and the end of the log.

## The headline

```text
1 person who should not can reach the project files, and 8 more perhaps: Can somebody connect an own computer and get an address in 192.0.2.0/24? An NFS export trusts every computer with such an address. Answer it with: usvaf data answer 3fa1c2d4 yes (or no) --by "YOUR NAME". Not counted: 2 locked accounts that could too, if somebody gives them a password or key. 3 of 14 kinds of ways were asked. Not asked: smb, snapshot, copy, backup, ...
```

| It begins with | It means |
|---|---|
| "2 people who should not can reach ..." | proven, with each step and the answer behind it |
| "..., and 8 more perhaps: ..." | for these people one answer is missing. The question that settles most stands there, the page lists the others. When a person has to answer it, the line says how |
| "Nobody is proven to reach ..., but 2 people perhaps: ..." | the same, and nobody is proven |
| "Not counted: 2 locked accounts ..." | their password is locked, they have no key, and the server asks no other service at a sign-in. So nobody can sign in with them today. A new password or key would change that |
| "No way found to ..." | nothing was found in the kinds of ways that were asked. It is no promise about the others |
| "Nobody knows yet who can reach ..." | the folder itself was not read in this run. Scan its system, with a login |

There are fourteen kinds of ways, such as NFS, sudo and keys, backup, batch jobs or the hypervisor. "Not asked" means that the systems that know the answer were not part of the run.

"Who should not" is everybody who is not under `--may` in `usvaf data add`. So a forgotten name on your list looks like an intruder. Correct the list in `~/.usvaf/data.yaml`.
Administrators whom you name there under `administrators` are listed apart. Even the scan account can turn up, when a folder is open to every account.

Whether an account can sign in is read from `passwd -S`, the lists of keys, the settings of the SSH server, and from PAM. Where one of these could not be read, or where a directory, Kerberos, certificates
or an unknown PAM module may let somebody in, the account stays under "perhaps".

What you answered with `usvaf data answer` stands under "answered by", with the name and the date. After a year the question is open again.

## The four verdicts

| Verdict | Meaning |
|---|---|
| fail | a fault was seen |
| pass | every entry of a complete list was looked at and was good, and the check was tried on the real product |
| not proved | an answer was missing, refused, cut off or odd, or the check was only tried on an example |
| does not apply | the thing is not there, for example no exports |

**"Not proved" is not "fine".** It stands under each system with its reason. The usual ones: the account may not ask, the depth was too low, or the system answered in a way that nobody has seen before.

**"To confirm"** stands beside a finding that you have to look at yourself first. Either the check was only tried on an example of the maker, or another scanner reported it.
Each finding has a line "Look yourself" with the command for that.

## Accept a risk

Each place of a finding has a key of 12 signs. When you decide to live with it:

```sh
usvaf accept 5f174fc21566 --reason "Passwords stay until the move in March" --until 2027-03-31 --by "Ana Example"
```

```text
Accepted until 2027-03-31: this-computer: SSH takes passwords, which can be guessed
```

- The key has to be in the last result. Accept before you scan something else.
- From the next scan on it stands under "Accepted by the owner" and no longer counts for the exit code. After the date it comes back by itself.
- It still counts for the question who can reach the data.
- To take it back, delete the entry in `~/.usvaf/accepted.yaml`.

## Compare two runs

```sh
usvaf report --since
usvaf report --since 20261225-190616-a396
```

The first line compares each system with the last run that had it, at the same depth and with the same products if there is one. The second one compares with a run that you name. `usvaf report RUN --since OLDER` compares two older ones. It writes a page `since-OLDER.html` beside the report. With `--json` it prints the same for programs.

```text
Compared with the run 20261225-200217-9ee2: 0 new, 1 repaired, 0 still there, 0 unclear.
Repaired (1):
  critical cache-a: anyone on the network can read and change this Redis, and often take over the server through it, tcp/6379 [the port is closed for this computer]
```

| It says | It means |
|---|---|
| New | the fault was not in the older run. "Perhaps not new" stands there when the older run could not see it |
| Repaired | the newer run proves it: the check passes now, the thing is gone, or the port said no |
| Unclear | the fault is not in the newer run, and nothing proves why. The reason stands beside it |
| Passed before and not decided now | nothing was found there, but the newer run cannot say that all is still fine |

Silence is never "repaired". These cases count as unclear: the system was not part of the newer run or not assessed, it has another address, the run looked less deep, the check had no answer, a port gave no answer at all, or only a program of others had seen the fault.
A fault whose name changes, such as a sudo rule with one more word, is one repaired and one new.

The page begins with the people: who came, who left, who was put on your list. Somebody "left" only when the newer run asked the same kinds of ways on the same systems and did not find a way. Results of an older release do not say who on your list gets in, so the first comparison leaves those people out.

## For a SIEM: events

```sh
usvaf report --events >> /var/log/usvaf/events.jsonl
```

One JSON object per line about the last run, or about `RUN`. Nothing is sent: your log shipper reads the file, and the folder has to be writable for your account and closed for others. Every line has the same fields in the same order, and `null` where one does not apply. The text is plain ASCII.

| `event` | When |
|---|---|
| `finding_opened` | the fault was not open before this run |
| `finding_open` | it is still there |
| `finding_repaired` | this run proves that it is gone |
| `finding_unknown` | it was open, and this run could not say what became of it. `why` has the reason. Leave the alarm open |
| `system_not_assessed` | nothing, or not all, is known about this system. `why` has the reason |
| `run_ended` | always the last line. `counts` has the numbers. When it is missing, the output was cut off |

| Field | What it holds |
|---|---|
| `schema` | `usvaf.event/1`. Another number means that a field changed its meaning |
| `id` | the same for the same event of the same run, so that a second import can be recognised |
| `time`, `run`, `depth` | the end of the run (UTC), its name and depth |
| `target`, `address` | the system |
| `key` | the fault. It stays the same from run to run: use it to join the events of one fault |
| `class`, `check`, `product`, `object`, `weight`, `sure`, `says`, `fix` | as in the result below. `product` is the adapter |
| `accepted_until` | set while the owner accepts the risk |
| `first_seen` | the run in which it was opened, looked up in the last 200 results |
| `belongs_to` | requirements of standards, see below |
| `why`, `counts` | see the events |

What a system answered and what was asked are left out, because an answer can hold too much. Names of systems, accounts and folders are in it, so treat the file like the report.
A run of some systems says nothing about the others: their faults stay open until a run looks at them again.

## For Prometheus: numbers

node_exporter reads files that end with `.prom` from the folder that you name with `--collector.textfile.directory`. Write the file under another name first, so that it never reads half of one:

```sh
usvaf report --metrics > /var/lib/node_exporter/usvaf.tmp && mv /var/lib/node_exporter/usvaf.tmp /var/lib/node_exporter/usvaf.prom
```

node_exporter needs to read it: `chmod 644` it when it runs under another account. The names of your systems and data are in it. We tried this with node_exporter 1.10.2.

| Number | What it says |
|---|---|
| `usvaf_last_run_timestamp_seconds` | when the last run ended |
| `usvaf_last_run_info{run,depth,version}` | which run it was |
| `usvaf_checks{verdict}` | checks by verdict |
| `usvaf_findings{weight,sure}` | open findings that nobody accepted |
| `usvaf_findings_accepted` | findings that the owner accepted |
| `usvaf_systems`, `usvaf_systems_not_assessed`, `usvaf_system_assessed{target}` | how many systems, and which one was not assessed (0) |
| `usvaf_data_known{data}` | 0: nobody knows who can reach it |
| `usvaf_data_people{data,state}` | people who should not reach it, `proven` or `possible`. The row is missing while nobody knows |
| `usvaf_data_ways_asked{data}` | how many of the fourteen kinds of ways were asked |

Four alarms that are worth having. The first one tells you that all the others are out of date:

```text
time() - usvaf_last_run_timestamp_seconds > 8 * 86400
usvaf_systems_not_assessed > 0 or usvaf_data_known == 0
usvaf_data_people{state="proven"} > 0
sum(usvaf_findings{weight="critical"}) > 0
```

## Standards

Each finding on the page has a line "Belongs to" with the numbers of requirements that ask for the opposite. This sorts a whole run by one standard:

```sh
usvaf report --standard pci
```

| Name | Standard |
|---|---|
| `pci` | PCI DSS v4.0.1 |
| `nist` | NIST SP 800-53 Revision 5, controls without their enhancements |
| `iso` | ISO/IEC 27001:2022, Annex A |
| `cis` | CIS Controls v8.1 |
| `owasp` | OWASP Top 10:2025, only where it fits: it is about web applications |

The table has one row for each requirement: evidence for a fault, evidence that looks good, and what is not proved. After it comes the longer list: the requirements that this program cannot see at all, such as rules on paper, training, doors, contracts and the answer to incidents.
For PCI DSS these are 240 of 280 numbers. `--json` gives the table to programs, and `standard-pci.html` lies beside the report.

**This is technical evidence and never a certification.** A good check shows one setting of one system at one moment. Which check belongs to which number is our own reading, in `usvaf/report/standards.yaml`, and an assessor may see it in another way. The program does not know which of your systems hold card data.

## For other programs: the whole result

`usvaf report --json` prints everything.

| Field | What it holds |
|---|---|
| `run`, `began`, `ended`, `depth`, `by` | which run, when (UTC), how deep, who started it |
| `targets[].name`, `.assessed` | false: do not trust the silence about this system |
| `targets[].closed` | ports that said no, as pairs of first and last. A port that is neither here nor under `ports` said nothing or was not asked |
| `targets[].parts[]` | for each product `state`, `why`, `counts`, `not_proved`, `passed`, `does_not_apply`; `over` is the way of asking, `old` a file that is too old |
| `findings[].key` | the same fault on the same system has the same key in every run |
| `findings[].class`, `.object` | the kind of fault and the thing that has to be repaired |
| `findings[].weight` | critical, high, medium or low |
| `findings[].sure` | `proven` or `to confirm` |
| `findings[].says`, `.seen`, `.want`, `.fix`, `.breaks`, `.confirm` | the texts of the page |
| `findings[].accepted` | null, or by whom, why and until when. `over` is true when that time has passed |
| `findings[].imported` | which other scanners said it too |
| `counts` | how many checks had which verdict |
| `reach.data[]` | for each data set `verdict` (`open`, `possible`, `none found`), `people`, `possible`, `administrators`, `allowed` (people on your list who get in), `ways`, `kinds`, `unread`. `if_given`: locked accounts that could, with a new password or key. `questions`: what is missing, with the `key` for `usvaf data answer` |
| `reach.answered` | what the owner answered, by whom and when. `counts` is false after a year |
| `log` | number and digest of the last entry in the log |

The program is young, so a field can still change. `usvaf` in the result is the release that wrote it.

The exit code of `usvaf scan` is the shortest alarm: 1 means findings, 4 means that a system was not assessed. See [start.md](start.md#9-scan).

## The log, and what "tamper-evident" means

`~/.usvaf/log/log.jsonl` holds one line for every approval, sign-in and question: when, which system and address, which line, on whose approval. Answers and secrets are not in it.

```sh
usvaf admin log
```

```text
354 entries, compared with 13 reports: whole
```

Each line is signed and holds the digest of the line before. Each report holds the digest of the last line. We tried what happens then:

| What somebody does | What `usvaf admin log` says |
|---|---|
| changes a word in line 5 | `line 5: content does not match its hash` |
| cuts off the last 20 lines | `anchor at entry 354: the log was truncated or replaced`, as long as a report from after that point is still there |

It ends with 1 when the log is not whole.

**What it does not do.** It cannot stop anybody from changing the log, it only shows a change. And the key that signs lies beside it, in `~/.usvaf/keys/log.pem`, because a run without
a person needs it. Whoever has your account can write a whole new log with valid signatures, and new reports to match. So it helps against accidents and against somebody who can only
write to that one file. To prove more, keep reports where your account cannot change them, for example in the archive of your auditors. The digest in such a report shows a log that was written anew.
