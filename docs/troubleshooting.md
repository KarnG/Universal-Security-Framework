# When something says no

The frequent ones first. Start with `usvaf doctor`: it finds most of them before a scan does. Every message here was seen in a try or stands in the code. Words in capitals stand for your own names.

## Starting

| Message | Cause | What to do |
|---|---|---|
| `do not run this as root` | the lock around other programs does not hold against root | work as yourself |
| `~/.usvaf is not there yet` | nothing was set up, or `--home` names another folder | `usvaf target add` makes it |
| `other people can open ~/.usvaf` | whoever can write there decides what the program does | `chmod 700 ~/.usvaf`. Under `/mnt/c` that is impossible: move it to the Linux home |
| `no system is approved` | nothing is on the list, or nobody approved it | [start.md](start.md#3-write-down-who-allowed-it) |
| `there is no terminal to ask for the passphrase` | a run without a person | `usvaf --passphrase-fd 3 scan 3< ~/.usvaf-passphrase` |
| `the passphrase is wrong, or the file was changed` | a slip, or the file `vault` is damaged | try again, then take `~/.usvaf/vault` from your backup |
| `targets.yaml`, then `..., entry 2: ...` | a slip in a file that you edited by hand | the message names the entry, the field and what would fit |
| `another run of this program holds ...` | two runs wrote into the log at the same moment | wait and start it again |

**`Lock around other programs: does NOT work`.** `usvaf doctor` says why and prints the lines that repair it. On Ubuntu since 23.10 AppArmor is the reason: paste the profile that it prints.
In a container it mostly cannot work, so use the computer itself or a virtual machine. It needs Linux 5.14 or newer. Without the lock Nmap, testssl.sh, ssh-audit and Trivy do not start,
imports and open places stay unread, and the report says so.

## Not allowed

| Message | Cause | What to do |
|---|---|---|
| `nobody has allowed anything on NAME` | no approval | `usvaf approve NAME` |
| `the approval ID for NAME ended on DATE` | its time is over, or somebody ended it. A running scan stops then too | `usvaf approve NAME`, as before with `--network`, `--by` and `--reference` |
| `the approvals were changed and cannot be read any more` | somebody edited `approvals.yaml` during a run, with a slip | the message names the entry. Until it is repaired nothing is allowed |
| `--days is a number from 1 to 365` | an approval has an end | choose a number in there |
| `ID already allows this on NAME` | two approvals for the same thing would be unclear | `usvaf approve --end ID`, then the new one |
| `ID allows the depth standard, not deep` | the approval is narrower than the scan | end it, and approve with `--depth deep` |
| `NAME leads to ADDRESS, which is not in the networks of its approval ID` | the name leads to an address that nobody approved | check the name service. If the address is right, use the two commands in the message: end the old approval, make one with `--network` |
| `ADDRESS is this computer itself` | an address that begins with 127 has to be named on purpose | the two commands in the message |
| `everything is stopped` | somebody used the stop switch | find out why, then `usvaf admin go` |
| `ID still allows something on NAME` | you want to remove a system that is approved | `usvaf approve --end ID` first |

## Signing in

| Message | Cause | What to do |
|---|---|---|
| `the host key of NAME is not known yet` | nobody compared it | `usvaf doctor` in a terminal, and answer its question |
| `NAME shows another host key than the stored one` | the server was installed anew, or somebody stands in between | ask its administrator **before** you store the new key with `usvaf doctor` |
| `NAME shows another certificate than the stored one` | it was renewed, or the same as above | the same |
| `the certificate of NAME cannot be checked` | it is signed by an authority of your own company | write `ca: /path/to/authority.pem` for that system into `targets.yaml`, or compare and store it with `usvaf doctor` |
| `NAME did not accept the key of ACCOUNT` | the script for the account was not run, or with another key, or `--from` names another address | run the script again. `/var/log/auth.log` or `journalctl -u ssh` on the server has the reason |
| `NAME did not accept the ...`, "account" or "token" | a wrong or old password, token or role | store it again. It is not tried twice, so that no account gets locked |
| `there is a credential LOGIN already` | the name is taken. Nothing was changed | for the same key on one more system `usvaf credential allow LOGIN NAME`, for another key another name, and `--replace` to change the old one |
| `there we sign in with: ...` | this product does not take this kind of credential | take one of the kinds that the message names. [products.md](products.md) says how to make it |
| `there is no credential LOGIN for NAME` | the name after `--login` was never stored | `usvaf credential add LOGIN ...` |
| `the credential LOGIN was not made for NAME` | each credential names its systems | `usvaf credential allow LOGIN NAME` |
| `the credential LOGIN ended on DATE` | its end came | see below, "Change a key or a password" |
| `nobody sits at the terminal ... so no password was tried` | first passwords need a person, or an approval that says otherwise | start the scan yourself, or see [default-passwords.md](default-passwords.md) |
| `... were tried ... within 24 hours, more are never tried` | the limit against locked accounts | scan this system again tomorrow, or in an hour when it says "within an hour". There is no switch for it |
| `this key has a passphrase of its own` | the program cannot type it | make a key for this tool alone, as in [start.md](start.md#4-an-account-for-the-scan) |
| `a password never goes over a plain line` | the directory offers no TLS | switch on LDAPS or StartTLS there |

## Asking

| Message | Cause | What to do |
|---|---|---|
| `NAME port ...`, and then "connection refused" or `no answer` | the service is off, or a firewall stands between | try `ssh` or `curl` from the same computer. For another port: `--port ssh=2222` in `usvaf target add` |
| `no SSH server answered at ADDRESS port ...` | a wrong address or port, or a firewall | compare the address with `usvaf target list`, then the same as above |
| `NAME did not answer on any port` | switched off, or a firewall drops everything | the same |
| `the administrator does not allow this question` | the account on the server is older than your program | write the script with `usvaf admin access` again and run it there |
| `the script of the scan account is not on the server any more` | somebody deleted `/usr/local/sbin/usvaf-read` | the same |
| `the account may not do this with sudo` | the line in `/etc/sudoers.d/usvaf-read` is missing, or another rule wins | the same. Without `--root` the program does not try sudo at all |
| `PROGRAM is not there` | the server lacks it, for example `getfacl` | install it there (package `acl`), or live with "not proved" |
| `no product knows the class NAME` | a slip in `--class`, or it belongs to a set that is off | the classes are in [products.md](products.md), the sets come with `usvaf admin sets` |
| `no end after 60 seconds` | a slow or busy system | ask again at a quiet time |
| `the last report has no open question ...` | the key is from an older report, or the question was settled | `usvaf report` shows the questions of today |
| `The newest published list of ... is of DATE, and it is here` | its publisher has no newer one | nothing. Fetching it again brings the same |
| `the list of known holes is not here yet` | Trivy has nothing to compare with | `usvaf admin lists` |
| `this check did not notice its own planted fault today` | the check does not work on this computer | please report it. It was not used, so it says nothing false |
| `the program stumbled` | a mistake in the program | please report the name in brackets, never the answer of your system |

## Files from others

| Message | Cause | What to do |
|---|---|---|
| `NAME could not be fetched` | no internet, or a proxy | get the file in another way, then `usvaf admin tools --from FILE` |
| `is none of the files in our list` | another release, or a damaged file | take exactly the address in `usvaf/tools.yaml` |
| `nothing was taken over: ...` | the import file is damaged, too large or of another form | [tools.md](tools.md) names the forms |
| `the collection is damaged` | the file from the Windows script was cut on its way | collect it again |

## The log

`the log in ... was changed or damaged` stops every run. Do not repair it. Copy the folder `~/.usvaf/log` away for whoever looks into it, then move `log.jsonl` out of there and start again.
From then on `usvaf admin log` says that older reports do not fit, because their entries are in the file that you moved away.
What the log can prove and what not: [report.md](report.md#the-log-and-what-tamper-evident-means).

## Change a key or a password

Every credential has an end, and it should be changed when somebody leaves who knew it.

```sh
ssh-keygen -q -t ed25519 -N "" -f ~/.ssh/usvaf-2027
usvaf admin access ubuntu --key-file ~/.ssh/usvaf-2027.pub > make-account.sh
usvaf credential add check --replace --kind key --for this-computer --until 2027-12-31 --user usvaf --key-file ~/.ssh/usvaf-2027
usvaf doctor
```

1. Run the new `make-account.sh` as root on every server. It replaces the old key, so the old one is worth nothing there from that moment.
2. `--replace` puts it in the place of the old one, whole. Name **all** its systems again. Without `--replace` a name that is there is refused.
3. The compared keys of the systems that you name stay. `usvaf doctor` shows whether everything still fits.
4. Delete the open key file afterwards. Passwords and tokens go the same way: change them at the product first.

**The passphrase itself.** `usvaf credential passphrase` asks for the old one and twice for the new one. Credentials, compared keys, sealed results and approvals for home directories stay as they are.
The new file is written beside the old one and read back before it takes its place, so a power cut leaves one whole file. Two things are left for you:

- Copies of `~/.usvaf/vault` from before, in a backup too, still open with the old passphrase. Delete them. When somebody may know the old one and may have a copy, change all credentials as well.
- The file for weekly runs needs the new passphrase. Without a terminal, `--new-fd` reads the new one from an open file, as `--passphrase-fd` does with the old one.

If you lost the passphrase there is no way back: move `~/.usvaf/vault` away and add each credential again.

## What the program cannot do about secrets in memory

- While a run lasts, the opened credentials are in the memory of the program. Another program in your account, or root, can read them there. Python cannot wipe a text for certain.
- The program does not keep the memory from being written to the swap file. Encrypt the disk, swap included.
- SSH keys go to `ssh` through memory and not through a file. Your own copy in `~/.ssh` stays where it is until you delete it.
- A passphrase in a file for weekly runs is as safe as that file.
