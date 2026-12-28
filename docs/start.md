# From nothing to a weekly report

For a system administrator who has never seen usvaf. You need a computer with Linux, or Windows with WSL, and the written permission of the owner of the systems.

The names and addresses here belong to a practice network: the server `build-a.example` in `127.23.0.0/24`. Put your own in their place.
Work as your ordinary user. The program refuses root on your computer. Only the script in step 4 runs as root, and that on the server.

## 1. Install

**Linux.** Python 3.10 or newer, the ssh program and Nmap. On Ubuntu and Debian:

```sh
sudo apt install python3 python3-venv openssh-client nmap
```

Then, in the folder with the source:

```sh
sh install.sh
usvaf --version
usvaf admin lists
```

Everything goes into `~/.local/share/usvaf` and `~/.local/bin/usvaf`. If the shell does not find `usvaf`, open a new terminal.
`usvaf admin lists` gets today's lists of known holes, almost 2 GB on the disk. Nothing about your systems is sent for it.
To ask AWS accounts, install with `sh install.sh --aws`.

**Windows with WSL.** Install Ubuntu in WSL and do the same there. Keep the source and your `~/.usvaf` in the Linux home, not under `/mnt/c`: a folder there
cannot be private, and the program refuses it. For Windows computers that you want to check, see [windows.md](windows.md).

**A company without internet.** On a computer with internet that has the same Python release and the same kind of processor, in the folder with the source:

```sh
python3 -m pip download --quiet -d packages -r requirements.txt
```

Get the files of the three programs too: their addresses and checksums are in `usvaf/tools.yaml`. Carry the whole folder over, and there:

```sh
sh install.sh --offline
usvaf admin tools --from ~/files/v3.2.5
usvaf admin tools
```

`--from` takes one file and knows by its checksum which program it is. The lists of known holes are the folder `~/.usvaf/lists` of a computer that ran
`usvaf admin lists`: copy it to the same place. After three days `usvaf doctor` calls them old. Without them everything else still works.

## 2. Name the first system

```sh
usvaf target add build-a build-a.example --class ubuntu --login build-check --root
```

- `--class` says what it is: `ubuntu`, `debian`, `rhel`, `sles` and so on. All classes are in [products.md](products.md).
- `--login build-check` is the name of the credential from step 5. Each key gets a name of its own. Leave it out for a look from outside only.
- `--root` means that some of the listed questions go through `sudo` on the server.

Nothing is asked yet.

## 3. Write down who allowed it

```sh
usvaf approve build-a --network 127.23.0.0/24 --by "Ana Example" --reference TICKET-2 --days 90
usvaf approve --list
```

```text
20261225-1     valid   until 2027-03-25 00:00  by Ana Example: login, services on build-a
```

- `services` is the look at open ports, `login` is signing in and reading settings. Both are the default. Say `--may services` for the first alone.
- `default-passwords` is never part of the default. It tries the first password that a maker published, see [default-passwords.md](default-passwords.md) before you allow it.
- `--network` is needed when the system is written as a name: the name may only lead to an address in there. So a changed name service cannot send the scan to a stranger.
- Without `--days` it holds 30 days, and one year at most. `usvaf approve --end 20261225-1` ends it now, also for a scan that is running: it stops before its next question. A new approval for the same thing needs that first. The list marks what is over with ENDED.
- This is a note for you and your auditors. The program does not ask the other person.

## 4. An account for the scan

```sh
mkdir -p -m 700 ~/.ssh
ssh-keygen -q -t ed25519 -N "" -f ~/.ssh/usvaf-build
usvaf admin access ubuntu --key-file ~/.ssh/usvaf-build.pub --from 127.0.0.1 > make-account.sh
```

`--from` is the address of your own computer as the server sees it, here 127.0.0.1, because our practice server is the same computer. The key then works from nowhere else.

Read `make-account.sh`, copy it to the server, and run it there as root:

```sh
sh make-account.sh
```

```text
Ready. The key can ask 29 questions and do nothing else.
```

The account has no password. Its key starts one small script, which answers the listed questions and refuses every other line. `sh make-account.sh remove` takes it all away.
After an update of usvaf write the script again and run it there: a question that the old one does not know is refused, and the report then says "not proved" or "perhaps".
For storage, databases and other products without such a script, [products.md](products.md) says which account is enough.

## 5. Store the credential

```sh
usvaf credential add build-check --kind key --for build-a --until 2027-06-30 --user usvaf --key-file ~/.ssh/usvaf-build
```

The first time you choose a passphrase with 12 characters or more. Nobody can restore it. Afterwards the private key lies encrypted in `~/.usvaf/vault`, so remove the open one:

```sh
rm ~/.ssh/usvaf-build
```

A name that is taken is refused. `usvaf credential allow build-check NAME` lets the same key also open another system, and `--replace` puts a new key in the place of the old one.

## 6. Is everything ready?

```sh
usvaf doctor
```

```text
Lock around other programs: works.
...
build-a shows this key:
    ssh-ed25519 SHA256:IX0hkoJPM4I2U0ySEsb1MBFk5IQc3znFaJXrwE9wlZM
  Compare it on the system itself: ssh-keygen -l -f /etc/ssh/ssh_host_ed25519_key.pub
Is it the same? [y/N] y
build-a: ssh, the key is stored now
```

If the first line says that the lock does not work, the lines after it repair it. On Ubuntu since 23.10 that is the normal case.

Run that `ssh-keygen` line on the server itself, by its console or by a way that you trust. Without a stored key nobody signs in there.
`usvaf doctor` ends with 0 when all is ready, else with 1.

## 7. Name the data that matters

```sh
usvaf data add projects --title "the project files" --place build-a:/srv/projects --may group:project-a
```

`--place` is the system and the folder on it. `--may` is who should get in: `group:NAME` or `account:NAME`, more than once if you like. Now the report begins with everybody else who gets in.

The same data on a second server is the same line with the other place. It adds to what is there:

```sh
usvaf data add projects --place files-1:/srv/projects
```

Some things no system can tell, for example whether a stranger can get an address in your network. The report then asks you, with a key of 8 signs. Your answer counts from the next scan on:

```sh
usvaf data answer 3fa1c2d4 no --by "Ana Example"
usvaf data list
```

It stands in `~/.usvaf/data.yaml` and in the report with your name and the date, counts for one year, and `forget` in the place of `no` takes it back.

## 8. See what would be asked

```sh
usvaf scan --dry-run
```

It prints every line and ends with `Nothing was sent.` What is not in there cannot be sent.

## 9. Scan

```sh
usvaf scan
```

One small server takes about 20 seconds. The end of the output names the report, a web page in `~/.usvaf/results`. [report.md](report.md) explains it.

| To do this | Write |
|---|---|
| one system | `usvaf scan build-a` |
| some products only | `usvaf scan --only linux --only packages` |
| without signing in anywhere | `usvaf scan --mode outside` |
| fewer ports and the short questions | `usvaf scan --depth fast` |
| all ports and testssl.sh | `usvaf scan --depth deep`. The approval has to allow it: end the old one, and say `--depth deep` in the new one |

Before the first scan of real systems go through [sign-off.md](sign-off.md). Test one system before you test a hundred. Four are asked at the same time.
Tell the people who watch your network before you begin: open ports are tried one by one, and that looks like an attack.

| Exit code | Meaning |
|---|---|
| 0 | nothing found in what was asked |
| 1 | there are findings |
| 2 | wrong use, or something is missing. The message says what |
| 3 | refused, and nothing was asked: stopped, or none of the systems has a valid approval |
| 4 | at least one system was not assessed in full, or not at all because it had no valid approval. The rest is not the whole truth |
| 130 | you pressed Ctrl+C |

## 10. Stop at once

In another terminal, or by any program that can create a file:

```sh
usvaf admin stop
```

It lays the file `~/.usvaf/STOP`. Every run looks for it before each question. What was already sent runs to its end, so a run ends within some seconds.
The systems that were cut off stand under "NOT ASSESSED", and the exit code is 4. Nothing runs again before `usvaf admin go`: a new scan ends at once with 3.

## 11. Every week by itself

A run without a person needs the passphrase from an open file. It never comes from a parameter or a variable, because other people on the computer could see those.

```sh
touch ~/.usvaf-passphrase
chmod 600 ~/.usvaf-passphrase
nano ~/.usvaf-passphrase
usvaf --passphrase-fd 3 scan 3< ~/.usvaf-passphrase
```

Know the price: whoever can read your files now has the passphrase and the vault. Use a computer for this that few people can enter, with an encrypted disk, or let your
secret manager write into the open file. After `usvaf credential passphrase` this file needs the new one too. The script `~/bin/usvaf-weekly`:

```sh
#!/bin/sh
# Checks everything that is approved. Exit 1 means findings, which is normal, so only 2 and more count as a failure.
usvaf=$HOME/.local/bin/usvaf
"$usvaf" admin lists
"$usvaf" --passphrase-fd 3 scan 3< "$HOME/.usvaf-passphrase"
code=$?
"$usvaf" report --since
[ "$code" -le 1 ] || { echo "usvaf ended with $code" >&2; exit "$code"; }
```

The line with `--since` writes what is new, what is repaired and who came or left. It compares each system with the last run that had it. In the first week it only says that there is nothing to compare.
For a SIEM or Prometheus add one of the lines from [report.md](report.md#for-a-siem-events) there.

Make it executable with `chmod 700 ~/bin/usvaf-weekly` and run it once by hand. Then choose one of three ways.

**systemd.** `~/.config/systemd/user/usvaf.service`:

```ini
[Unit]
Description=Weekly security check with usvaf

[Service]
Type=oneshot
ExecStart=%h/bin/usvaf-weekly
```

`~/.config/systemd/user/usvaf.timer`:

```ini
[Unit]
Description=Weekly security check with usvaf

[Timer]
OnCalendar=Mon 06:00
Persistent=true

[Install]
WantedBy=timers.target
```

Switch it on with `systemctl --user enable --now usvaf.timer`. `loginctl enable-linger` lets it run while you are signed out.
Do not add settings that lock the service in, such as `PrivateUsers` or `RestrictNamespaces`: usvaf needs these parts of the kernel for its own lock.

**cron.** Add this line with `crontab -e`:

```text
0 6 * * 1  $HOME/bin/usvaf-weekly >> $HOME/usvaf-weekly.log 2>&1
```

**Windows Task Scheduler.** WSL does not run when nobody uses it, so let Windows start it. Make a basic task, weekly, with the action "Start a program":
program `wsl.exe`, arguments `-d Ubuntu -- /home/YOU/bin/usvaf-weekly`.

We could not try three things here, for want of a Windows and of a running systemd: the task in Windows, `systemctl` and `loginctl`. Start each once by hand and look for a new folder in `~/.usvaf/results`.

An approval ends. A weekly run after that ends with code 3, or with 4 when other systems still have one, and says so. That is why the script passes the code on.

## 12. Update

Get the new source, read what changed, and run `sh install.sh` again in it (with `--aws` or `--offline` if you used that). It replaces the program and leaves `~/.usvaf` alone.
When a new release asks new questions, write the script from step 4 again and run it on the servers. Until then they say "the administrator does not allow this question".

Keep a copy of `~/.usvaf`, without the folders `lists` and `tools`. Without `vault` or the passphrase you have to enter every credential again.

`usvaf credential passphrase` changes the passphrase and keeps all credentials. Make a new copy afterwards and delete the older ones: they still open with the old passphrase.

## 13. Remove everything

On each server, as root:

```sh
sh make-account.sh remove
```

```text
The account and its rights are gone.
```

On your computer. The last folder holds your credentials, the log and all reports, so keep a copy if an auditor may ask:

```sh
rm -rf ~/.local/share/usvaf ~/.local/bin/usvaf
rm -rf ~/.usvaf ~/.usvaf-passphrase ~/bin/usvaf-weekly
```

Take the timer, the line in cron or the task in Windows out as well.

When something says no: [troubleshooting.md](troubleshooting.md).
