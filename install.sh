#!/bin/sh
# Installs prodmask from its GitHub releases, on Linux and macOS:
#
#   sh install.sh [--version VERSION] [--dir FOLDER]
#
# It downloads the release's checksums.txt and the archive for this system,
# stops unless the archive's SHA-256 is the one listed there, and puts the one
# file prodmask into the folder, ~/.local/bin by default. It never uses sudo,
# and leaves an older copy alone until every step before has worked.
#
# .github/install-test.sh tests it offline; CI runs that on both systems.
set -eu

repo=https://github.com/ProdMask/ProdMask
# The temporary folder, and the new file beside the old one until it takes its
# place. cleanup removes both, however the script ends.
tmp=
new=

usage() {
	cat <<EOF
Installs prodmask from its GitHub releases, on Linux and macOS.

Usage: sh install.sh [--version VERSION] [--dir FOLDER]

  --version VERSION  a release such as 0.19.0 (default: the newest)
  --dir FOLDER       where to put prodmask (default: ~/.local/bin)

For Windows, download the zip from $repo/releases
EOF
}

die() {
	printf 'install.sh: %s\n' "$*" >&2
	exit 1
}

have() { command -v "$1" >/dev/null 2>&1; }

# Whether there's a curl to use. One from snap sees a /tmp of its own, so it
# can't write to the temporary folder.
have_curl() {
	case $(command -v curl) in
	'' | */snap/*) return 1 ;;
	esac
}

cleanup() {
	[ -z "$new" ] || rm -f "$new"
	[ -z "$tmp" ] || rm -rf "$tmp"
}

# A release, with or without its v: 0.19.0, v0.19.0 or 0.19.0-rc.1.
is_version() {
	case $1 in
	*[!0-9A-Za-z.-]*) return 1 ;;
	esac
	printf '%s\n' "$1" | grep -Eq '^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$'
}

# Prints this system as the archives' names have it, such as linux_amd64.
platform() {
	case $(uname -s) in
	Linux) os=linux ;;
	Darwin) os=darwin ;;
	*) die "this script is for Linux and macOS. Other builds: $repo/releases" ;;
	esac
	case $(uname -m) in
	x86_64 | amd64) arch=amd64 ;;
	aarch64 | arm64) arch=arm64 ;;
	*) die "prodmask is built for amd64 and arm64 only, and this is $(uname -m)" ;;
	esac
	printf '%s_%s\n' "$os" "$arch"
}

# Downloads the URL $1 to the file $2.
download() {
	if have_curl; then
		curl -fsSL --proto '=https' --retry 3 --retry-delay 2 -o "$2" "$1" ||
			die "can't download $1"
		return
	fi
	wget -O "$2" "$1" 2>"$tmp/wget.log" || {
		grep . "$tmp/wget.log" | tail -n 1 >&2
		die "can't download $1"
	}
	# Some BusyBox builds of wget don't check the server's certificate, and
	# only mention it.
	if grep -q 'certificate validation not implemented' "$tmp/wget.log"; then
		die "this wget doesn't check the server's certificate. Install curl, then run this again"
	fi
}

# Prints the SHA-256 of the file $1.
sha256() {
	if have sha256sum; then
		sha256sum <"$1"
	else
		shasum -a 256 <"$1"
	fi | cut -d ' ' -f 1
}

# Puts the unpacked prodmask into the folder $1. The new file is written
# beside the old one, and has to run before a rename puts it in its place.
put() {
	[ ! -d "$1/prodmask" ] || die "$1/prodmask is a folder"
	new=$(mktemp "$1/.prodmask.XXXXXX") ||
		die "can't write to $1. Choose another folder with --dir"
	cat "$tmp/prodmask" >"$new" || die "can't write to $1"
	chmod 755 "$new"
	says=$("$new" version) ||
		die "the new prodmask doesn't run from $1, so nothing was installed"
	mv -f "$new" "$1/prodmask" || die "can't write $1/prodmask"
	new=
	printf 'Installed %s in %s\n' "$says" "$1"
}

# Says so when the shell wouldn't find the prodmask in the folder $1 by name.
check_path() {
	first=$(command -v prodmask || true)
	# dash, BusyBox and bash all know -ef, which POSIX has since 2024.
	# shellcheck disable=SC3013
	if [ -z "$first" ]; then
		cat <<EOF

That folder isn't on your PATH. To run prodmask by its name, add this line to
your shell's startup file, such as ~/.profile or ~/.zshrc:

  export PATH="$1:\$PATH"
EOF
	elif ! [ "$first" -ef "$1/prodmask" ]; then
		printf 'Your PATH finds another prodmask first: %s\n' "$first"
		printf 'To run this one by its name, put %s before it.\n' "$1"
	fi
}

main() {
	version=
	dir=${HOME:+$HOME/.local/bin}
	while [ $# -gt 0 ]; do
		case $1 in
		-h | --help)
			usage
			return
			;;
		--version)
			version=${2:-}
			is_version "$version" || die "--version needs a release such as 0.19.0"
			version=${version#v}
			;;
		--dir)
			dir=${2:-}
			[ -n "$dir" ] || die "--dir needs a folder"
			;;
		*) die "unknown option $1. See --help" ;;
		esac
		shift 2
	done
	[ -n "$dir" ] || die "HOME isn't set, so choose a folder with --dir"
	target=$(platform) || exit 1
	have_curl || have wget || die "needs curl or wget, and a curl from snap won't do"
	have sha256sum || have shasum || die "needs sha256sum or shasum, to check the download"

	trap cleanup EXIT
	trap 'exit 1' HUP INT PIPE TERM
	tmp=$(mktemp -d "${TMPDIR:-/tmp}/prodmask.XXXXXX") || die "can't make a temporary folder"

	from=latest/download
	[ -z "$version" ] || from=download/v$version
	download "$repo/releases/$from/checksums.txt" "$tmp/checksums.txt"
	# The archive's line: its SHA-256, two spaces, and its name, which holds
	# the version.
	pattern="^[0-9a-f]{64}  prodmask_[0-9A-Za-z.-]+_$target\\.tar\\.gz\$"
	[ "$(grep -cE "$pattern" "$tmp/checksums.txt")" = 1 ] ||
		die "the release's checksums.txt doesn't list one archive for $target"
	line=$(grep -E "$pattern" "$tmp/checksums.txt")
	archive=${line##* }
	listed=${archive#prodmask_}
	listed=${listed%"_$target.tar.gz"}
	[ "${version:-$listed}" = "$listed" ] ||
		die "the release $version lists an archive of $listed"

	printf 'Downloading %s\n' "$archive"
	download "$repo/releases/download/v$listed/$archive" "$tmp/$archive"
	[ "$(sha256 "$tmp/$archive")" = "${line%% *}" ] ||
		die "$archive doesn't match the release's checksums.txt, so nothing was installed"
	tar -xzf "$tmp/$archive" -C "$tmp" prodmask || die "can't unpack $archive"

	mkdir -p -- "$dir" || die "can't make $dir. Choose another folder with --dir"
	dir=$(CDPATH='' cd -- "$dir" && pwd) || die "can't open $dir"
	put "$dir"
	check_path "$dir"
}

# The last line, so a download that was cut short runs nothing.
main "$@"
