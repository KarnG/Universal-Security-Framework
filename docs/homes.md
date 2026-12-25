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
    usvaf target add files-1 192.0.2.20 --class ubuntu
    usvaf credential add files-1-homes --kind key --for files-1 --until 2027-01-31 --user usvaf-look --key-file ~/.ssh/usvaf-homes
    usvaf homes approve files-1 --area /home --by "Your Name" --reference "IT rules, section 7"
    usvaf homes check files-1      # is the reader the right one? Looks at no home
    usvaf homes run files-1        # shows how many, not where
    usvaf homes open               # shows where, whose, and what to do

Run it on the server that has the homes, not over a network file system. `sh homes.sh remove` takes everything away again.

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

Twice another model made invented files that the reader had not seen. Only the first try on such files is a fair test, because afterwards
the reader learned from what it had missed.

| first try on unseen files | first set, 2,908 files | second set, 1,800 files, harder |
|---|---|---|
| files with a password or key found | 65 % together | 64 % |
| files with pay or other personnel data found | | 37 % |
| harmless files wrongly named | 5.7 % | 6.8 % |

The reader has learned from both sets since then. On the second one it now finds 89 % and names 0.2 % wrongly, but it has seen those files, so this
says only that the known gaps are closed. Until a third unseen set is measured, count on it to find about two of three files, and not all of them.
Weak spots: free text without any telling word, scanned pages, pictures, encrypted files, languages other than English, German, French, Spanish and Japanese.
**A file that is not listed is not proven clean.**
