# How to read a report

Each run writes a folder in `~/.usvaf/results`: `report.html` to read, `result.json` for programs, and for each Linux server `known-holes-NAME.csv` with every known hole of its packages.
`usvaf report` shows the last result again, `usvaf report RUN` an older one. RUN is the name of its folder.

A report names people, computers and open doors. Treat it like a master key: do not mail it around.

## Read it in this order

1. **Not assessed.** Systems that could not be reached or signed in to. Nothing is known about them, so repair this first.
2. **Who can reach the data that matters.**
3. **What to repair.** The worst first. One entry for each repair, however many places it has.
4. **System by system.** Open ports, what passed, what was not proved.
5. **What this report does not know.** What it takes for granted, and the end of the log.

## The headline

```text
1 person who should not can reach the project files. 3 of 14 kinds of ways were asked. Not asked: smb, snapshot, copy, backup, ...
```

| It begins with | It means |
|---|---|
| "2 people who should not can reach ..." | proven, with each step and the answer behind it |
| "Nobody is proven to reach ..., but for 2 people an answer is missing" | perhaps. The page lists the missing answers, the most useful first |
| "No way found to ..." | nothing was found in the kinds of ways that were asked. It is no promise about the others |
| "Nobody knows yet who can reach ..." | the folder itself was not read in this run. Scan its system, with a login |

There are fourteen kinds of ways, such as NFS, sudo and keys, backup, batch jobs or the hypervisor. "Not asked" means that the systems that know the answer were not part of the run.

"Who should not" is everybody who is not under `--may` in `usvaf data add`. So a forgotten name on your list looks like an intruder. Correct the list in `~/.usvaf/data.yaml`.
Administrators whom you name there under `administrators` are listed apart. Even the scan account can turn up, when a folder is open to every account.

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

There is no command for this yet. The keys stay the same from run to run, so `diff` can do it. Put the names of your runs in place of these:

```sh
keys='import json, sys
for f in json.load(sys.stdin)["findings"]: print(f["key"], f["target"] + ":", f["says"], f["object"])'
usvaf report 20261225-190616-a396 --json | python3 -c "$keys" | sort > old.txt
usvaf report 20261225-190805-688a --json | python3 -c "$keys" | sort > new.txt
diff old.txt new.txt
```

```text
> 9dac9532553d build-a: SSH takes passwords, which can be guessed tcp/22
```

`>` is new, `<` is gone. Gone does not mean repaired: perhaps it was not asked this time. Only compare runs with the same systems and the same depth, and look at "Not assessed" and "Not proved" in the newer one.

## For a SIEM and other programs

`usvaf report --json` prints the whole result. One line for each finding, for programs that read JSON lines:

```sh
usvaf report --json | python3 -c 'import json, sys
run = json.load(sys.stdin)
for f in run["findings"]: print(json.dumps({"run": run["run"], "time": run["ended"], **{k: f[k] for k in ("key", "target", "check", "class", "object", "weight", "sure", "says", "fix")}}))' > findings.jsonl
```

| Field | What it holds |
|---|---|
| `run`, `began`, `ended`, `depth`, `by` | which run, when (UTC), how deep, who started it |
| `targets[].name`, `.assessed` | false: do not trust the silence about this system |
| `targets[].parts[]` | for each product `state`, `why`, `counts`, `not_proved`, `passed` |
| `findings[].key` | the same fault on the same system has the same key in every run |
| `findings[].class`, `.object` | the kind of fault and the thing that has to be repaired |
| `findings[].weight` | critical, high, medium or low |
| `findings[].sure` | `proven` or `to confirm` |
| `findings[].says`, `.seen`, `.want`, `.fix`, `.breaks`, `.confirm` | the texts of the page |
| `findings[].accepted` | null, or by whom, why and until when. `over` is true when that time has passed |
| `findings[].imported` | which other scanners said it too |
| `counts` | how many checks had which verdict |
| `reach.data[]` | for each data set `verdict` (`open`, `possible`, `none found`), `people`, `possible`, `ways`, `kinds`, `unread` |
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
