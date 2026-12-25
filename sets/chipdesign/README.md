# Shared engineering computers

Off by default. Switch it on with `usvaf admin sets --on chipdesign`.

A process kit, a library or the design of a customer under a non-disclosure agreement is **important data** like any other. No special
check is needed for the main question, who can reach it although they should not. Name it, with the people who signed:

```
usvaf data add kit-a --title "Process kit A" --place files1.example:/kits/a --may group:kit-a-signed
usvaf data add birch --title "Project Birch" --place files1.example:/projects/birch --may group:birch
```

One data set for each kit and each project: then the report answers for each wall by itself. The computers that mount the folders are
targets too, because whoever becomes root there, or may run a job there, comes in that way.

This set adds what keeps such a wall whole from one day to the next, on targets of the class `engineering`: whether new files keep the
group of the project, whether everybody else has a right on the folder, whether the group is one that everybody has, and the umask.
The servers that hold designs are targets of their own:

| Class | What is read there |
|---|---|
| `subversion-server` | the settings of every repository that `svnserve` hands out, and who may read its passwords |
| `git-server` | what `git daemon` hands out. It knows no accounts |
| `p4-server` | release, start line and folder of Perforce P4. Its own rights and settings are not read, see below |

Repositories that lie on a shared folder and are opened as files are only as safe as that folder: name it as important data.

Not covered:

- Keysight SOS and DesignSync. Their makers do not publish how their files look.
- The protections and settings inside of Perforce P4. They lie in its own database. Its administrator can print them with
  `p4 protects -a` and `p4 configure show`.
- Git behind GitLab, Gitea or a web server, and Subversion behind a web server. Other rules hold there.
- `git daemon` when systemd or inetd starts it for each call: then it is not in the list of processes, and nothing is said about it.
- Which design files a person really opened. Nothing in this set opens a file of a project or lists what is in its folder.
