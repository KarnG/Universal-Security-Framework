# Passwords and pay data in home directories

This answers one question: does anybody keep passwords, keys, pay lists or appraisals where every colleague can read them?

It is off until the owner allows it, and it is built so that the answer reaches the owner only.

## Before you start

- In many countries people, their works council or a data protection officer have to know before. The program asks for a reference
  (`--reference`) and keeps it with every result. It cannot judge whether that reference is enough.
- Make an SSH key for this alone: `ssh-keygen -t ed25519 -N "" -f ~/.ssh/usvaf-homes`. It is stored encrypted here; delete the file afterwards.

## Step by step

    usvaf homes script --area /home --key-file ~/.ssh/usvaf-homes.pub --leave-out works-council > homes.sh
    # the administrator of the file server reads homes.sh and runs it there as root: sh homes.sh
    usvaf target add files-1 192.0.2.20 --class ubuntu      # not needed when files-1 is on the list already
    usvaf credential add files-1-homes --kind key --for files-1 --until 2027-01-31 --user usvaf-look --key-file ~/.ssh/usvaf-homes
    usvaf homes approve files-1 --area /home --network 192.0.2.0/24 --by "Your Name" --reference "IT rules, section 7"
    usvaf homes check files-1      # is the reader the right one? Looks at no home
    usvaf homes run files-1        # shows how many, not where
    usvaf homes open               # shows where, whose, and what to do

`--network` is needed when the system is written as a name, or with an address that begins with 127 (this computer itself). To change an approval, end the old one first:
`usvaf approve --end ID`, then the line with `homes approve` again.

Run the script on the server that has the homes, not over a network file system. `sh homes.sh remove` takes everything away again.

## Who can do what

| | can | cannot |
|---|---|---|
| Owner, with the passphrase | allow an area, start, open results | see a password or an amount: the reader never sends one |
| Somebody who can write into the program's folder, without the passphrase | see how many files there are, and delete results. A result that they write themselves is shown as not signed | allow an area, change an approval, start, see a place |
| Somebody with the key alone | start the reader on an allowed area and read the places | open closed files, run another command, look at another area |
| Administrator of the server | choose the areas, leave folders out, take it away | see results, unless they watch what the reader does on their own server |

An administrator can open every home anyway, and whoever can change the program on the owner's computer can change what it does. This check stops
neither of them.

## What the reader does

- It runs as an ordinary account without a password and without sudo. It refuses to run as root. So it sees what colleagues see, and a file that it
  cannot open is counted, not opened in another way.
- It reads text, Office and OpenDocument files, PDF (with `pdftotext` on the server), mail, archives, notebooks, shell histories and key files.
- It opens files for reading only, does not change the time of the last access where the system allows that, takes the lowest priority, and slows down
  when the disks get slow.
- It also names lists of sick days, home addresses, warnings and dismissals, because they harm people as much as a pay list.
- It sends the place, the kind, the owner, who can read it, and whether the same secret lies elsewhere. Never the value, and never a part of it.
  The names of files are sent, and a name can itself be private: that is why the result is sealed.
- Each start stands in the log of the server and in the log here. Each opening of a result does too.

Results older than 90 days are deleted the next time the command runs.

## How much it finds

Three times another model made invented files that the reader had not seen. Only the first try on such files is a fair test, because afterwards
the reader learned from what it had missed.

| first try on unseen files | first set, 2,908 files | second set, 1,800 files, harder | third set, 3,400 files, nine languages |
|---|---|---|---|
| files with a password or key found | 65 % together | 64 % | 87 % |
| files with pay found | | 37 % together with other personnel data | 31 % |
| appraisals found | | | 28 % |
| harmless files wrongly named | 5.7 % | 6.8 % | 7.9 % |

For the third set the kinds of files were then split at random. The reader learned from one half; the texts of the other half were never opened, only counted.
After learning from half of the kinds, on the other half:

| the half that was only counted | before | after |
|---|---|---|
| files with a password or key found | 90 % | 93 % |
| files with pay found | 36 % | 76 % |
| appraisals found | 32 % | 90 % |
| harmless files wrongly named | 9.0 % | 6.1 % |
| harmless files marked "look" | 14.0 % | 15.7 % |

On the half that it learned from it finds 97 to 99 % and names none wrongly, which says only that those gaps are closed. The other half is not a fresh set either:
the same model wrote both, the half that was read repeats its names and sentences about people from kind to kind, so the other half probably shares them. The names of its kinds were
known, own examples were written for some of them, and the sums were counted about ten times during the work. **Expect less on real files**, above all for appraisals.

Afterwards the other half was opened too, and the reader learned from it: reviews of software and public client ids are no longer taken for appraisals and passwords. On all 3,400 files it
now finds 97 % of the files with a password or key, 94 % of those with pay and 95 % of the appraisals, and names 6 of 2,500 harmless files wrongly (12 % are marked "look"). These files are all known now, so this
is no forecast. **For your own files, count on the first try of the table above to the last table: about nine of ten files with passwords, and between a third and three quarters of the files about pay and people.**

What it still misses: cost plans by person (only "look"), some chats about a colleague, a password without digits in program code. Data in files named fixture, sample, mock or dummy, and typical sample
data in tests, is marked "look" at most, because a real password can lie there too.
Other weak spots: free text without any telling word, scanned pages, pictures, encrypted files, languages other than English, German, French, Spanish, Italian, Dutch, Polish, Portuguese, Swedish and Japanese.
**A file that is not listed is not proven clean.**
