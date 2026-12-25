#!/bin/sh
# Installs usvaf for your own account, on Linux or in WSL. Nothing is installed for the whole computer, and nothing needs root.
#   sh install.sh             the program, and the scanners that it starts
#   sh install.sh --offline   only the program, from packages in the folder ./packages
#   sh install.sh --aws       also the library that signs questions to AWS (goes together with --offline)
# To remove it: delete ~/.local/share/usvaf and ~/.local/bin/usvaf. Your settings and results stay in ~/.usvaf
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" != 0 ] || { echo "Run this as yourself, not as root: as root the lock around other programs cannot work." >&2; exit 1; }
offline= aws=
for word in "$@"; do
    case $word in --offline) offline=1 ;; --aws) aws=botocore ;; *) echo "There is --offline and --aws, but no $word" >&2; exit 1 ;; esac
done
place=${XDG_DATA_HOME:-$HOME/.local/share}/usvaf

python=
for name in python3.13 python3.12 python3.11 python3.10 python3; do
    if command -v "$name" >/dev/null && "$name" -c 'import sys; sys.exit(sys.version_info < (3, 10))'; then python=$name; break; fi
done
[ -n "$python" ] || { echo "Python 3.10 or newer is needed: sudo apt install python3 python3-venv" >&2; exit 1; }
command -v ssh >/dev/null || { echo "The ssh program is needed: sudo apt install openssh-client" >&2; exit 1; }

echo "Installing into $place with $("$python" --version)"
mkdir -p "$place" "$HOME/.local/bin"
rm -rf "$place/new"
if ! "$python" -m venv "$place/new" 2>/dev/null; then
    rm -rf "$place/new"
    echo "Python cannot make its own folder here. On Ubuntu and Debian: sudo apt install python3-venv" >&2
    exit 1
fi
if [ "$offline" ]; then
    "$place/new/bin/pip" install --quiet --no-index --find-links packages -r requirements.txt $aws
else
    "$place/new/bin/pip" install --quiet --disable-pip-version-check -r requirements.txt $aws
fi
mkdir "$place/new/program"
cp -R usvaf checks sets "$place/new/program/"
rm -rf "$place/old"
if [ -d "$place/now" ]; then mv "$place/now" "$place/old"; fi
mv "$place/new" "$place/now"
rm -rf "$place/old"

cat > "$HOME/.local/bin/usvaf" <<END
#!/bin/sh
PYTHONPATH=$place/now/program exec $place/now/bin/python3 -m usvaf "\$@"
END
chmod 755 "$HOME/.local/bin/usvaf"
usvaf=$HOME/.local/bin/usvaf
"$usvaf" --version
if [ -z "$offline" ]; then "$usvaf" admin tools --fetch; fi
echo
echo "Ready. Next: $usvaf doctor"
case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) echo "The folder $HOME/.local/bin is not in your PATH yet. Open a new terminal, or write the whole path." ;; esac
