# The first password that a maker published

Many devices come with an account and a password that stand in the manual. Everybody knows them, so CIS and PCI DSS 2.2.2 ask every company to check that they were changed.
With your approval the program tries exactly these, and nothing else.

## Before you allow it

- **It is a sign-in.** The device writes it into its log and may send an alarm. Tell the people who watch that.
- **It can lock an account.** One or two wrong passwords do not lock a device with usual settings. A device that locks after one or two, or somebody who mistyped just before, can lose the account for some minutes, or until an administrator opens it.
- **Some devices ask a directory for every account**, `admin` and `root` too. Then the wrong password counts there. Give such a system the tag `central-login` in `targets.yaml`, and nothing is tried.

## How to allow it

    usvaf target add pdu-1 192.0.2.31 --class raritan
    usvaf approve pdu-1 --may services --may default-passwords --by "Your Name" --days 7
    usvaf scan pdu-1

`--by` is needed: somebody answers for it. If an approval for `services` is there already, leave `--may services` out, because two for the same thing are refused.
The class says what the system is. Without one the program goes by what the look at the open ports recognises, for example a Grafana or an iDRAC. `usvaf admin questions passwords` lists the products with the page of each maker.

A run without a person at the terminal tries nothing. If you want it every week, say so with `--unattended` in the approval.

## What it does

1. It looks at the open ports and picks the products that fit. A product that is not on the list is left out, and the report says that this proves nothing.
2. It asks without a password whether there is a sign-in. If not, none is sent.
3. It writes the try into the signed log, makes it, and waits two seconds. One at a time, over all systems and all runs.
4. After a success it does nothing with the session and closes it. Over SSH it does not even open one. A device that asks for a new password gets no answer.

The certificate or host key is not compared here, unlike everywhere else in this program: the password is public. It still goes only to the approved address.

## The limits

| | At most |
|---|---|
| passwords for one account of one system | 2 in 24 hours |
| tries for one system, by name or by address | 5 in 24 hours |
| tries for one account name, all systems together | 2 in an hour |

They are fixed. They are counted from the log, so a second run or a crash does not begin anew. If the log cannot be read, nothing is tried. Many devices with the account `admin` therefore need many hours: scan them in small groups.
A success ends it for the account. A lock, a limit, a broken connection or an answer that is neither yes nor no ends it for the system.

Never tried: directories (Active Directory, LDAP, Kerberos), Windows, machines with the tags `ot` or `semi`, and accounts that are not local to a device. You cannot add a list of your own.

## What the report says

- **A fault** names the system, the service and the account. The password stands nowhere: it is "the maker's first password", and the page of the maker tells it.
- **Refused** means: the published passwords that were tried do not work, over the way that is named. The table of the system says how many. Any other weak password stays unseen.
- **Not proved** means: not all of them were tried, or the answer was not clear. SNMP says nothing to a wrong word, so there a "no" is never certain. The same holds for Redfish, CloudStack and Zabbix, until these sign-ins were tried on the real products.

After a fault: give the account a new password, then look into the log of the device for other sign-ins with it. A scan within 24 hours can say "not tried" because of the limits.

## What is missing

Products whose first password is made for each device or chosen at the start need no try: HPE iLO, new Dell and Supermicro servers, ONTAP, Proxmox, Jenkins, newer cameras. Printers and many cameras sign in through a page of their own
without a documented interface, so they are not on the list. Most device entries were only tried against stand-ins, not on the device: `docs/products.md` names what was real.
