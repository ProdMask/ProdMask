#!/bin/sh
# Offline tests for install.sh, against made-up releases. The script sees only
# the tools in $bin: stand-ins for uname and curl or wget, and links to this
# system's own for the rest, so nothing here touches the network.
# Run: sh .github/install-test.sh (it prints only failures, and exits 1 if
# there are any). To try another shell: TEST_SH=dash sh .github/install-test.sh
set -u
script=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)/install.sh
shell=$(command -v "${TEST_SH:-sh}") || exit 1

n=0
fails=0
check() { # check <name> <want> <got>
	n=$((n + 1))
	if [ "$2" != "$3" ]; then
		fails=$((fails + 1))
		printf 'FAIL %s\n  want: %s\n  got:  %s\n' "$1" "$2" "$3"
	fi
}
has() { # has <name> <text the output needs>
	case $out in
	*"$2"*) check "$1" yes yes ;;
	*) check "$1" "...$2..." "$out" ;;
	esac
}
tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT

# --- The releases, laid out as github.com serves them.
site=$tmp/site/ProdMask/ProdMask/releases
sum() {
	if command -v sha256sum >/dev/null; then sha256sum <"$1"; else shasum -a 256 <"$1"; fi | cut -d ' ' -f 1
}
pack() { # pack <version> <target> <line>...: prodmask is a script of the lines
	mkdir -p "$tmp/pack" "$site/download/v$1"
	archive=$site/download/v$1/prodmask_$1_$2.tar.gz
	target=$2
	shift 2
	printf '%s\n' '#!/bin/sh' "$@" "# $target" >"$tmp/pack/prodmask"
	chmod 755 "$tmp/pack/prodmask"
	echo readme >"$tmp/pack/README.md"
	tar -czf "$archive" -C "$tmp/pack" README.md prodmask
}
sums() { # sums <version>: lists its archives in its checksums.txt
	for f in "$site/download/v$1"/*.gz; do
		printf '%s  %s\n' "$(sum "$f")" "${f##*/}"
	done >"$site/download/v$1/checksums.txt"
}
for t in linux_amd64 linux_arm64 darwin_amd64 darwin_arm64; do
	pack 9.9.9 "$t" 'echo prodmask 9.9.9'
done
sums 9.9.9
echo "$(sum "$script")  prodmask_9.9.9_windows_amd64.zip" >>"$site/download/v9.9.9/checksums.txt"
mkdir -p "$site/latest/download"
cp "$site/download/v9.9.9/checksums.txt" "$site/latest/download/"

pack 9.9.8-rc.1 linux_amd64 'echo prodmask 9.9.8-rc.1' && sums 9.9.8-rc.1
# Releases that must not install: the archive changed after its checksum, no
# prodmask in it, one that doesn't run, another version's archive, no archive
# for this system, the same line twice, and a web page as checksums.txt.
pack 1.0.1 linux_amd64 'echo prodmask 1.0.1' && sums 1.0.1 && pack 1.0.1 linux_amd64 'echo changed'
pack 1.0.2 linux_amd64 'echo prodmask 1.0.2'
tar -czf "$site/download/v1.0.2/prodmask_1.0.2_linux_amd64.tar.gz" -C "$tmp/pack" README.md && sums 1.0.2
pack 1.0.3 linux_amd64 'exit 7' && sums 1.0.3
mkdir "$site/download/v1.0.4" && cp "$site/download/v9.9.9/checksums.txt" "$site/download/v1.0.4/"
pack 1.0.5 linux_arm64 'echo prodmask 1.0.5' && sums 1.0.5
pack 1.0.6 linux_amd64 'echo prodmask 1.0.6' && sums 1.0.6
line=$(cat "$site/download/v1.0.6/checksums.txt") && echo "$line" >>"$site/download/v1.0.6/checksums.txt"
mkdir "$site/download/v1.0.7" && echo '<html>Unicorn!</html>' >"$site/download/v1.0.7/checksums.txt"

# --- The tools.
bin=$tmp/bin
mkdir -p "$bin" "$tmp/nocurl" "$tmp/nosum" "$tmp/snap/bin" "$tmp/t"
for t in cat chmod cut grep gzip mkdir mktemp mv rm sh tail tar; do
	ln -s "$(command -v "$t")" "$bin/$t"
done
cat >"$bin/uname" <<'EOF'
#!/bin/sh
case $1 in
-s) echo "$T_OS" ;;
-m) echo "$T_ARCH" ;;
esac
EOF
# curl and wget: logs the URL, then copies the file it names out of the site.
cat >"$tmp/fetch" <<'EOF'
#!/bin/sh
while [ $# -gt 0 ]; do
	case $1 in
	-o | -O) to=$2 && shift ;;
	https://*) url=$1 ;;
	esac
	shift
done
echo "${url#https://github.com/ProdMask/ProdMask/releases/}" >>"$T_LOG"
[ -z "$T_STOP" ] || kill -TERM "$PPID"
[ -z "$T_NOTE" ] || echo "$T_NOTE" >&2
from=$T_SITE/${url#https://github.com/}
if ! [ -f "$from" ]; then
	printf 'stand-in: 404 Not Found\n\n' >&2
	exit 22
fi
cat "$from" >"$to"
EOF
chmod 755 "$bin/uname" "$tmp/fetch"
for t in "$bin"/*; do ln -s "$t" "$tmp/nosum/" && ln -s "$t" "$tmp/nocurl/"; done
ln -s "$tmp/fetch" "$bin/curl"
ln -s "$tmp/fetch" "$tmp/nosum/curl"
printf '#!/bin/sh\nexit 23\n' >"$tmp/snap/bin/curl"
chmod 755 "$tmp/snap/bin/curl"
for t in sha256sum shasum; do
	command -v "$t" >/dev/null && ln -s "$(command -v "$t")" "$bin/$t" && ln -s "$bin/$t" "$tmp/nocurl/$t"
done

# install <arguments>: runs the script. An empty home leaves HOME unset.
os=Linux arch=x86_64 path=$bin note='' stop=''
install() {
	env -i PATH="$path" ${home:+"HOME=$home"} TMPDIR="$tmp/t" T_OS="$os" T_ARCH="$arch" \
		T_SITE="$tmp/site" T_LOG="$tmp/log" T_NOTE="$note" T_STOP="$stop" \
		"$shell" "$script" "$@" 2>&1
}
# run <arguments>: the same. Sets out to what it printed, code to its exit
# status and urls to what it downloaded, without the releases' address.
run() {
	: >"$tmp/log"
	out=$(install "$@")
	code=$?
	urls=$(tr '\n' ' ' <"$tmp/log")
}
fresh() { # a new home, with no prodmask in it
	h=$((${h:-0} + 1))
	home=$tmp/home$h
	mkdir "$home"
}
old() { # a new home, with an older prodmask in it
	fresh
	mkdir -p "$home/.local/bin"
	echo old >"$home/.local/bin/prodmask"
}
# What the home holds: the last line of its prodmask, and any other file.
holds() {
	tail -n 1 "$home/.local/bin/prodmask" 2>/dev/null
	find "$home" "$tmp/t" -type f ! -path "$home/.local/bin/prodmask"
}
refused() { # refused <name> <message> <arguments>: and the old copy stays
	name=$1 message=$2
	shift 2
	old
	run "$@"
	check "$name: exit status" 1 "$code"
	has "$name: message" "install.sh: $message"
	check "$name: the old copy stays, and nothing else" old "$(holds)"
}

# --- It installs.
fresh
run
check "the newest release: exit status" 0 "$code"
check "the newest release: what's installed" "# linux_amd64" "$(holds)"
check "the newest release: downloads" \
	"latest/download/checksums.txt download/v9.9.9/prodmask_9.9.9_linux_amd64.tar.gz " "$urls"
check "the newest release: mode 755" "$home/.local/bin/prodmask" "$(find "$home" -type f -perm 755)"
has "the newest release: message" "Installed prodmask 9.9.9 in $home/.local/bin"
has "a folder that isn't on the PATH" "export PATH=\"$home/.local/bin:\$PATH\""
for t in 'Linux amd64 linux_amd64' 'Linux aarch64 linux_arm64' 'Linux arm64 linux_arm64' \
	'Darwin x86_64 darwin_amd64' 'Darwin arm64 darwin_arm64'; do
	# shellcheck disable=SC2086 # three words
	set -- $t
	os=$1 arch=$2
	old
	run
	check "$t" "# $3" "$(holds)"
done
os=Linux arch=x86_64
old
ln "$home/.local/bin/prodmask" "$home/running"
run
check "an old copy isn't written over, since it may be running" old "$(cat "$home/running")"
for v in 9.9.8-rc.1 v9.9.8-rc.1; do
	old
	run --version "$v"
	check "--version $v: downloads" \
		"download/v9.9.8-rc.1/checksums.txt download/v9.9.8-rc.1/prodmask_9.9.8-rc.1_linux_amd64.tar.gz " "$urls"
	check "--version $v replaces an older copy" "# linux_amd64" "$(holds)"
done
fresh
run --dir "$home/a new/folder"
has "--dir with a space" "Installed prodmask 9.9.9 in $home/a new/folder"
check "--dir: only there" "$home/a new/folder/prodmask" "$(find "$home" -type f)"
out=$(cd "$home" && home='' install --dir near)
has "a relative --dir, without HOME" "in $(cd "$home/near" && pwd -P)"
path=$tmp/nocurl
ln -s "$tmp/fetch" "$tmp/nocurl/wget"
fresh
run
check "with wget" "0 # linux_amd64" "$code $(holds)"
path=$tmp/snap/bin:$tmp/nocurl
fresh
run
check "with wget when curl is from snap" "0 # linux_amd64" "$code $(holds)"

# --- What it says about the PATH.
fresh
path=$bin:$home/.local/bin
run
check "on the PATH" "Downloading prodmask_9.9.9_linux_amd64.tar.gz
Installed prodmask 9.9.9 in $home/.local/bin" "$out"
ln -s "$home/.local/bin" "$tmp/link"
path=$bin:$tmp/link
run
check "on the PATH through a link" "Installed prodmask 9.9.9 in $home/.local/bin" "$(echo "$out" | tail -n 1)"
mkdir "$tmp/other" && cp "$home/.local/bin/prodmask" "$tmp/other/"
path=$bin:$tmp/other:$home/.local/bin
run
check "another copy first" "Your PATH finds another prodmask first: $tmp/other/prodmask
To run this one by its name, put $home/.local/bin before it." "$(echo "$out" | tail -n 2)"
path=$bin

# --- It refuses, and leaves the old copy alone.
refused "a changed archive" "prodmask_1.0.1_linux_amd64.tar.gz doesn't match the release's checksums.txt" --version 1.0.1
refused "an archive without prodmask" "can't unpack prodmask_1.0.2_linux_amd64.tar.gz" --version 1.0.2
refused "a prodmask that doesn't run" "the new prodmask doesn't run from" --version 1.0.3
refused "another version's archive" "the release 1.0.4 lists an archive of 9.9.9" --version 1.0.4
for v in 1.0.5 1.0.6 1.0.7; do
	refused "the checksums.txt of $v" "the release's checksums.txt doesn't list one archive for linux_amd64" --version "$v"
	check "the checksums.txt of $v: no archive" "download/v$v/checksums.txt " "$urls"
done
refused "a release that isn't there" "can't download https://github.com/ProdMask/ProdMask/releases/download/v8.0.0/checksums.txt" --version 8.0.0
for v in '' latest 9.9 9.9.9/.. ../../x '9.9.9; id' '9.9.9
x'; do
	refused "--version '$v'" "--version needs a release such as 0.19.0" --version "$v"
	check "--version '$v': downloads" "" "$urls"
done
refused "--version without a value" "--version needs a release such as 0.19.0" --version
refused "--dir without a value" "--dir needs a folder" --dir
refused "an unknown option" "unknown option --dir=x. See --help" --dir=x
os=MINGW64_NT-10.0
refused Windows "this script is for Linux and macOS. Other builds: https://github.com/ProdMask/ProdMask/releases"
os=Linux arch=armv7l
refused "32-bit ARM" "prodmask is built for amd64 and arm64 only, and this is armv7l"
arch=x86_64
path=$tmp/nosum
refused "no sha256sum" "needs sha256sum or shasum, to check the download"
check "no sha256sum: downloads" "" "$urls"
path=$tmp/nocurl
note='wget: note: TLS certificate validation not implemented'
refused "a wget that checks no certificate" "this wget doesn't check the server's certificate."
note=''
refused "wget and a release that isn't there" "can't download" --version 8.0.0
has "wget's own reason" "stand-in: 404 Not Found"
rm "$tmp/nocurl/wget"
refused "no curl and no wget" "needs curl or wget"
path=$tmp/snap/bin:$tmp/nocurl
refused "only a curl from snap" "needs curl or wget, and a curl from snap won't do"
path=$bin
home=''
run
check "no HOME and no --dir" "1 install.sh: HOME isn't set, so choose a folder with --dir" "$code $out"
fresh
mkdir -p "$home/.local/bin/prodmask"
run
has "a folder named prodmask" "install.sh: $home/.local/bin/prodmask is a folder"
if [ "$(id -u)" != 0 ]; then # root may write anywhere
	fresh
	mkdir "$home/ro" && chmod 555 "$home/ro"
	run --dir "$home/ro"
	has "a folder it can't write to" "install.sh: can't write to $home/ro. Choose another folder with --dir"
	run --dir "$home/ro/new"
	has "a folder it can't make" "install.sh: can't make $home/ro/new. Choose another folder with --dir"
	chmod 755 "$home/ro"
fi
old
stop=yes
run
stop=''
check "stopped half-way" "1 old" "$code $(holds)"
install | :
check "nobody reads its output: no temporary file is left" "" "$(find "$tmp/t" -mindepth 1)"

# --- A copy of the script that was cut short, after any of its lines, does
# nothing at all.
full=$script
script=$tmp/cut.sh
fresh
: >"$tmp/logs"
i=1
while [ "$i" -lt "$(wc -l <"$full")" ]; do
	head -n "$i" "$full" >"$script"
	run
	cat "$tmp/log" >>"$tmp/logs"
	i=$((i + 1))
done
check "a cut-off script downloads and installs nothing" "" "$(cat "$tmp/logs")$(find "$home" -type f ! -path "$home")"
script=$full

run --help
check "--help: exit status" 0 "$code"
has "--help" "Usage: sh install.sh [--version VERSION] [--dir FOLDER]"
check "no temporary file is left" "" "$(find "$tmp/t" -mindepth 1)"

# Silent when everything passes, like gofmt -l.
if [ "$fails" -ne 0 ]; then
	echo "$fails of $n checks failed"
	exit 1
fi
