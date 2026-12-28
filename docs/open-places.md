# What lies in places that need no password

A share, a web folder or a database that lets everybody in is one finding. What lies in it decides how bad it is. This part goes in,
without any login, looks into some files and says where passwords, keys or private data of people lie. It never shows a value.

It is off until the owner allows it for a target.

## Step by step

    usvaf target add files-1 192.0.2.20 --class server      # not needed when files-1 is on the list already
    usvaf approve files-1 --network 192.0.2.0/24 --may services --may open-places --by "Your Name"
    usvaf scan files-1 --only services --only places
    usvaf homes open        # pay lists, appraisals and the like: where they are. Only the owner's key opens this

The places of passwords are in the ordinary report, because somebody has to change those passwords. The places of private data
are not: the report gives their number, and the list is sealed for the owner.

**Signed or not.** Once you have a passphrase, the scan asks for it and signs this list. The first `usvaf credential add` or `usvaf homes approve` lets you choose one. A scan before that works too,
but then `usvaf homes open` says that nobody signed the result: somebody who can write into your folder `~/.usvaf` could have written it.
Add `--reference` to the approval when there is a ticket or a contract. It is shown beside the result.

## Where it looks

| Place | How far |
|---|---|
| Web folder that lists its files | files |
| FTP, NFS (version 3), Windows shares, rsync | files |
| Buckets (S3 protocol) | files. Name the buckets in the target's options, or let the server list them |
| Elasticsearch, OpenSearch | some entries of each index |
| MongoDB | up to 20 entries of each collection |
| Image registry | the settings of the images, not their layers |
| Redis, etcd | names of the keys only, never a value |

## What holds it back

- It starts only where the look at the open ports, in the same run, got something without a password.
- A door that asks for a login stays closed. It tries no password, not even an empty one, beyond what the protocol calls anonymous.
  After ten closed doors in one place it leaves that place.
- For each place: 20,000 names, 300 files (200 with telling names, 100 by chance), the first 256 KB of a file (5 MB for Office
  files and PDF), 100 MB, 15 minutes, five files and 25 requests a second at the most.
- It only reads. It follows no link that leads out of the place.
- The program that reads runs inside the lock (docs/design.md) and reaches this one address only. A file that attacks the reader
  meets a program that can open no file of yours and call nobody. Without the lock this part does not run.
- `usvaf admin stop` ends it within seconds.

## What it leaves behind

Reading leaves traces: lines in the server's log, on some servers a new access time of a file, and with NFS perhaps an entry in the
list of mounts. Tell the people who watch the logs, and give them the time from the report.

## What it cannot tell you

- Three hundred files are a sample. A place with more says "not proved", never "clean".
- It knows passwords and pay data by their shape and the words around them. It misses some, and flags some harmless ones.
- Finding nothing only counts when every list was complete and every file was read whole. Otherwise the report says "not proved".
- It does not look into pictures, encrypted files or the layers of images, and not into NFS version 4 alone.
- A share that lets only *some computers* in may say no to this one and yes to its neighbour.
