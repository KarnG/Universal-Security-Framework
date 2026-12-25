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
For targets of the class `subversion-server` it reads the settings of every repository that `svnserve` hands out.

Not covered: Keysight SOS, DesignSync and Perforce P4. The first two do not publish how their files look, and P4 keeps its settings in
its own database and not in a file. Say who may enter there in their own administration.
