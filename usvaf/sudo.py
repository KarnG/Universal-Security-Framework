"""What a command of a sudo rule is worth: root, every file, nothing, or nobody knows. For every product that shows such rules.

A command that we do not know is never called harmless. The names were compared with gtfobins.org, the rules for wildcards and folders
with sudoers(5), and the forms marked "tried" with sudo 1.9.15.
"""

from __future__ import annotations

import fnmatch
import re
from typing import NamedTuple

ROOT, READS, ASK, HARMLESS = "root", "reads every file", "nobody knows", "harmless"

HELPER = "/usr/local/sbin/usvaf-read"       # what our own scan account may run. It refuses everything but the questions, see access.py
SYSTEM = {"/bin", "/sbin", "/usr/bin", "/usr/sbin"}


def _words(text: str) -> frozenset[str]:
    return frozenset(text.split())


# Give a prompt when they get no script: shells and languages.
PROMPTS = _words("sh bash dash ash zsh ksh mksh csh tcsh fish rbash yash sash elvish busybox python pypy perl ruby irb lua luajit php node nodejs tclsh wish expect ghci julia jshell jrunscript jjs R Rscript octave gnuplot pwsh guile sqlite3 gdb "
                 "mysql mariadb psql redis-cli ftp lftp sftp ncftp smbclient")
# Open a shell or another file from inside, whatever file the rule names.
EDITORS = _words("vi vim vimdiff view rvim rview ex ed red nvim nano pico rnano emacs joe jed mcedit mc visudo vipw vigr")
PAGERS = _words("less more most man pg screen tmux tmate")
# Start other programs, write any file, or change who may do what, when the caller may choose the arguments.
FREE = _words("""sudo doas env nice ionice nohup timeout time setsid stdbuf xargs parallel watch flock script scriptreplay ld.so chroot unshare nsenter setpriv capsh setarch taskset chrt choom unbuffer rlwrap start-stop-daemon runuser setuidgid softlimit
 su sg newgrp passwd chpasswd usermod useradd adduser groupmod groupadd gpasswd newusers chsh
 systemctl systemd-run service journalctl loginctl timedatectl busctl machinectl systemd-nspawn openvt at batch crontab run-parts
 apt apt-get aptitude dpkg dpkg-reconfigure yum dnf microdnf tdnf rpm rpmbuild zypper pacman snap flatpak apk pip pipx easy_install gem npm npx yarn pnpm composer cpan cargo go conda
 docker podman nerdctl ctr crictl kubectl helm lxc lxd incus buildah skopeo runc virsh virt-install qemu-system-x86_64 qemu-img vagrant ansible ansible-playbook puppet chef-client salt salt-call terraform
 find awk gawk mawk nawk sed tar bsdtar cpio pax zip unzip 7z 7za 7zr rar unrar ar rsync scp ssh sshpass ssh-agent ssh-keygen ssh-copy-id sshfs rclone borg restic
 tee cp mv dd install ln chmod chown chgrp chattr setfacl setcap shuf split csplit sort xxd patch sponge logsave rename
 mount debugfs dmsetup exportfs mount.nfs
 make gmake cmake ninja gcc cc g++ clang ld as git svn hg cvs m4 gdbserver strace ltrace perf valgrind bpftrace bpftool rust-gdb rustc java javac mvn gradle ant
 curl wget aria2c axel nc ncat netcat socat telnet openssl nmap tcpdump tshark wireshark dumpcap iftop hping3 ip iptables-save iptables dhclient wg-quick openvpn dnsmasq
 mail mailx sendmail exim mutt procmail logrotate rsyslogd syslog-ng fail2ban-client certbot needrestart
 insmod modprobe kexec ldconfig sysctl update-alternatives alternatives kmod
 nginx apache2 httpd apachectl apache2ctl mysqld postgres pg_ctl initdb mysqldump pg_dump pg_dumpall pg_restore mongo mongosh mongodump redis-server
 dstat ncdu ranger fzf pandoc latex pdflatex tex enscript cowsay ffmpeg convert gimp xdotool dbus-send gdbus pkexec facter exiftool dosbox msfconsole sqlmap crash
 srun sbatch salloc bsub""")
# Print any file when the caller may choose the arguments: password hashes, private keys, everybody's data.
READERS = _words("""cat tac head tail nl od hd hexdump strings base32 base64 basenc cut paste join comm diff sdiff cmp column fold fmt expand unexpand pr rev uniq grep egrep fgrep zgrep rg ag jq yq tr wc look last lastb
 zcat bzcat xzcat zless zmore gunzip gzip bzip2 xz lz4 zstd dialog whiptail file date arp ss nm readelf objdump dig getent dmesg dmidecode du ls stat md5sum sha1sum sha256sum sha512sum getfacl ausearch smartctl lsof""")
NEEDS_ROOT = _words("""su sg passwd chpasswd chage usermod useradd adduser userdel groupmod groupadd gpasswd newusers visudo vipw vigr systemctl service apt apt-get aptitude dpkg yum dnf rpm zypper snap mount chroot modprobe insmod kexec""")
# Whatever arguments they get, these open no file of the caller's choice, start nothing and write nothing.
NOTHING = _words("uptime true false whoami id groups nproc arch uname hostid free df lsmod lsblk who w tty pwd logname sync vmstat reboot poweroff halt")

# Whole commands without a wildcard that do one thing.
UNIT = r"(?!debug-shell|rescue|emergency)[A-Za-z0-9_][A-Za-z0-9_.:@-]*"
FORMS = tuple(re.compile(form) for form in (
    rf"systemctl( --no-pager| --quiet| -q)* (start|stop|restart|reload|try-restart|reload-or-restart|is-active|is-enabled|is-failed)( {UNIT})+",
    rf"systemctl --no-pager( -[ln0-9]+| --full)* (status|show)( {UNIT})+", rf"systemctl (status|show)( {UNIT})+ --no-pager", r"systemctl daemon-reload",
    rf"service {UNIT} (start|stop|restart|reload)",
    r"journalctl --no-pager( -[a-z0-9]+| [A-Za-z0-9_.@:][A-Za-z0-9_.@:-]*)*",
    r"shutdown( -[hrPHc])?( now| \+\d+| \d\d:\d\d)?",
    r"passwd (-S|--status)( -a| [a-z_][a-z0-9_-]*)", r"chage -l [a-z_][a-z0-9_-]*",
    r"(apt|apt-get|yum|dnf|zypper) (-q |-y )*(update|check-update|refresh|makecache)" , r"(yum|dnf) (-q )?(list|repolist)( installed| updates)?",
    r"exportfs (-s|-v)", r"exportfs -ra?", r"sshd (-t|-T)", r"visudo -c( -q)?", r"nginx -t", r"(apachectl|apache2ctl) (configtest|graceful)",
    r"(cat|head|tail|grep|egrep|zcat|ls|stat|wc)( -[A-Za-z0-9]+| \d+)*( /(var/log|proc)/(?!.*\.\.)[A-Za-z0-9_./-]+)+",
    r"(dmidecode|smartctl|lspci|lsusb|ss|netstat|lsof|ps|pvs|vgs|lvs|dmesg)( -(?!-dump-bin|-from-dump|H\b|-human|F|D|k\b)[A-Za-z0-9=-]*| (?!kill)[A-Za-z0-9,]+| /dev/[A-Za-z0-9/]+)+",
    r"crontab -l( -u [a-z_][a-z0-9_-]*)?", r"umount /[A-Za-z0-9_./-]+",
))
WHOLE_ROOT = tuple(re.compile(form) for form in (
    r"su( -| -l| --login| -s \S+| -m| -p)*( root)?", r"passwd( root)?", r"crontab( -e| -u root| -)*", r"(systemd-run|unshare|nsenter|chroot).* (/bin/|/usr/bin/)?(ba|da|z|k)?sh",
    r"(sudo|env|nice|nohup|setsid|script|doas)( -i| -s| -q| /dev/null)*( (/bin/|/usr/bin/)?(ba|da|z|k)?sh)?", r"systemctl (start|restart|enable|enable --now) (debug-shell|rescue|emergency)\S*"))
# The first word decides what these do, and most of their words give nothing. Only the listed ones do.
BY_WORD = {"docker": "run exec create cp build compose load import plugin", "podman": "run exec create cp build", "nerdctl": "run exec create cp build", "kubectl": "exec run apply create cp edit debug replace patch", "systemctl": "edit link enable set-environment",
           "git": "clone fetch pull grep config diff log -c", "ip": "netns -b -batch", "virsh": "create define edit", "snap": "install run", "npm": "install exec run i", "service": "", "openssl": "", "timedatectl": "",
           "crontab": "-e -u", "journalctl": "", "passwd": "-d", "useradd": "", "iptables": "", "exportfs": ""}

# Files that decide who is root, or that root runs.
SENSITIVE = re.compile(r"^/(etc/(passwd|shadow|group|gshadow|sudoers|doas|crontab|anacrontab|cron|at\.|ld\.so|profile|bash|zsh|environment|fstab|exports|inittab|rc|init|pam|security|systemd|ssh|udev|modprobe|modules|polkit|dbus|xinetd|apt|yum|dnf|nsswitch|aliases|\W|$)"
                       r"|(root|usr|s?bin|lib(32|64)?|boot|opt|var/spool)(/|$)|[*?\[]|$)")
QUIET_FILES = {"/etc/motd", "/etc/issue", "/etc/issue.net", "/etc/hosts"}
OWN_FOLDER = re.compile(r"/(home|users|tmp|var/tmp|dev/shm|scratch)/", re.I)
QUESTION = "may this program be used to become root?"


class Power(NamedTuple):
    grade: str
    why: str


def _stems(name: str) -> set[str]:
    """python3.12, vim.tiny and php8.3 are python, vim and php."""
    if re.fullmatch(r"ld(-linux.*|64|-\d.*)?\.so(\.\d)?", name):
        return {"ld.so"}
    stem = re.sub(r"[-.]?\d[\d.]*[a-z]?$", "", name)
    return {name, stem, stem.partition(".")[0] if stem.partition(".")[0] in ("vim", "nc", "mkfs", "emacs") else stem}


STRONG = PROMPTS | EDITORS | PAGERS | FREE
TARGETS = [f"{folder}/{name}" for name in ("bash", "python3", "vim", "python3.12", "perl5.38", "vim.tiny", "vim.basic", *sorted(STRONG)) for folder in sorted(SYSTEM | {"/usr/local/bin"}, reverse=True)]


def is_password(command: str) -> bool:
    return bool(_stems(command.split()[0].rpartition("/")[2]) & {"passwd", "chpasswd"})


def _by_pattern(path: str) -> Power:
    """A folder means every program directly in it, and `*` stops at a slash (tried)."""
    if path.endswith("/"):
        hits = [target for target in TARGETS if target.rpartition("/")[0] == path.rstrip("/")]
    else:
        depth = path.count("/")
        hits = [target for target in TARGETS if target.count("/") == depth and all(fnmatch.fnmatchcase(part, wanted) for part, wanted in zip(target.split("/"), path.split("/")))]
    return Power(ROOT, f"it also means {hits[0]}") if hits else Power(ASK, f"which programs does {path} mean, and may one of them be used to become root?")


def _edits(files: str) -> Power:
    """`sudoedit`: the editor runs as the caller, the file is written as root."""
    names = files.split()
    if not names or any(SENSITIVE.match(name) and name not in QUIET_FILES or ".." in name for name in names):
        return Power(ROOT, "it edits a file that decides who is root")
    return Power(HARMLESS, "") if set(names) <= QUIET_FILES else Power(ASK, "may somebody become root by changing this file?")


def power(command: str, *, loads: bool = False, noexec: bool = False, root: bool = True) -> Power:
    """`loads`: the caller sets variables such as LD_PRELOAD (SETENV, tried). `noexec`: programs inside are held back. `root`: the rule leads to root and not to another account."""
    text = " ".join(command.split())
    if text == "ALL":
        return Power(ROOT, "every command")
    if text == "list" or not text:
        return Power(HARMLESS, "") if text else Power(ASK, QUESTION)
    path, _, args = text.partition(" ")
    if path == "sudoedit" or path.endswith("/sudoedit"):
        return _edits(args)
    if path.startswith("^"):
        return Power(ASK, "which programs does this expression mean, and may one of them be used to become root?")
    found = _known(path, args, noexec, root)
    if loads and found.grade != ROOT:
        return Power(ROOT, "SETENV or env_keep lets the caller load a library into it")
    return found


def _known(path: str, args: str, noexec: bool, root: bool) -> Power:
    if path == HELPER and not args:
        return Power(HARMLESS, "")
    if path.endswith("/") or re.search(r"[*?\[]", path):
        return _by_pattern(path)
    folder, _, name = path.rpartition("/")
    stems, words = _stems(name), [] if args == '""' else args.split()
    free = not args or ("*" in args and not args.startswith("^"))
    line = " ".join((name, *words))
    fixed = bool(args) and not re.search(r"[*?\[\\^]", args)
    if fixed and folder in SYSTEM and any(form.fullmatch(line) for form in FORMS):
        return Power(HARMLESS, "")
    if folder in SYSTEM and name in NOTHING:
        return Power(HARMLESS, "")
    if not root and stems & NEEDS_ROOT:
        return Power(ASK, "may this program be used to become the other account?")
    if stems & EDITORS or stems & PAGERS:
        return Power(ASK, "NOEXEC holds back a shell, may it still show or write another file?") if noexec and stems & PAGERS else Power(ROOT, "one opens a shell or another file from inside")
    if fixed and any(form.fullmatch(line) for form in WHOLE_ROOT):
        return Power(ROOT, "it gives a root shell")
    if stems & PROMPTS and (free or all(word.startswith("-") for word in words) and not {"-V", "-v", "--version"} & set(words)):
        return Power(ROOT, "it runs what the caller types")
    if "passwd" in stems and re.search(r"[*?\[]", args) and fnmatch.fnmatchcase("root", args):
        return Power(ROOT, "it sets the password of root")
    if stems & FREE and free:
        limited = next((BY_WORD[stem] for stem in stems if stem in BY_WORD), None)
        if not args or limited is None or words[0].startswith("*") or words[0] in limited.split():
            return Power(ROOT, "the caller chooses its arguments")
    if stems & READERS and free:
        return Power(READS, "the caller chooses which file it shows")
    if OWN_FOLDER.match(path):
        return Power(ASK, f"who may change {path}? Whoever can is root")
    if stems & (PROMPTS | FREE | READERS):
        return Power(ASK, "may this program, called in just this way, be used to become root?")
    return Power(ASK, QUESTION)
