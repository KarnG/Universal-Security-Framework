# Sign-off before the first real use

One page for the owner of the systems and for the person who runs usvaf. Print it, or copy it into your ticket. Do not begin while a box is open.
When a new kind of system joins, go through parts 2 and 3 again.

## 1. Who allows it

- [ ] The owner of every system has allowed the check in writing. `usvaf approve --list` shows the same systems, the same end and the number of that permission.
- [ ] For systems at a provider or in a cloud: their rules for scans were read. For systems of customers: they agreed.
- [ ] The people who watch the network know the day and the address from which it comes.
- [ ] No machines of a factory, medical devices or building controls are on the list, unless their maker agreed. They get only a connect to their ports, and even that can be too much.
- [ ] Looking into open places or home directories is off, or allowed separately. For homes the works council or your people know it: see [homes.md](homes.md).

Allowed by: ____________________  Reference: ____________________  Until: ____________

## 2. The accounts for the scan

- [ ] Every account is one for this alone and can only read. [products.md](products.md) names the smallest one for each product. No account of an administrator is used because it was quicker.
- [ ] On servers the script from [start.md](start.md#4-an-account-for-the-scan) was read by the administrator before it ran.
- [ ] `usvaf credential list` shows for each credential an end and only the systems that it is for.
- [ ] `usvaf doctor` ends with 0, and the keys of the systems were compared on the systems themselves.

## 3. What was tried, and what was not

- [ ] `usvaf admin coverage` was read. It says for each product how many checks were tried on the real product, and how many only on an example of its maker.
- [ ] Everybody who gets the report knows: a check that was only tried on an example never says "pass", and its findings are "to confirm". So look yourself before you repair.
- [ ] `usvaf scan --dry-run` was read by somebody who knows the systems. It shows every line and sends nothing.
- [ ] One system of each kind was scanned first, and nothing on it changed or slowed down. Its report was compared with what its administrator knows.

Products here that were only tried on examples: ________________________________________

First system of each kind, date, who looked: ________________________________________

## 4. The report

- [ ] These people get it, and nobody else: ________________________________________
- [ ] It is kept in a place that only they can open, and a copy lies where the account of the scan cannot change it.
- [ ] Somebody repairs what it finds, somebody accepts risks, and both are named: ____________________
- [ ] Everybody knows its limits: "pass" is one setting at one moment, "not proved" is not "fine", and the list of standards is no certification.
- [ ] Events or numbers for monitoring go only to systems whose readers may see the names in them.

## 5. The passphrase and the computer

- [ ] The passphrase of the vault is in ____________________ (a password manager or a safe). Two people can get it. Nobody can restore it.
- [ ] For runs without a person: the file with the passphrase is readable for one account alone, and few people can enter that computer. Its disk is encrypted.
- [ ] A copy of `~/.usvaf` without `lists` and `tools` is made regularly, and is protected like the original.

## 6. How to stop

- [ ] Everybody who may have to stop it knows the line, and tried it once: `usvaf admin stop`. Nothing is asked any more within some seconds. `usvaf admin go` ends the stop.
- [ ] Without the program: an empty file `~/.usvaf/STOP` in the account that runs the scan does the same.
- [ ] To end one permission: `usvaf approve --end ID`. To end an account: `sh make-account.sh remove` on the server, or block it in your directory.
- [ ] Reachable while it runs: ____________________  Phone: ____________________

Owner: ____________________  Runs usvaf: ____________________  Date: ____________
