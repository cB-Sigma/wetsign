#!/bin/sh
# Installs wetsign from a wetsign release on GitHub, after checking the
# downloaded archive against the release's checksums.txt (.goreleaser.yaml).
#
#   curl -fsSL https://raw.githubusercontent.com/cB-Sigma/wetsign/main/scripts/install.sh | sh
#
# Settings go on the sh side of the pipe:
#   ... | VERSION=v0.1.0 sh                        a given release instead of the latest
#   ... | sudo env BINDIR=/usr/local/bin sh        somewhere other than ~/.local/bin
# Linux and macOS, amd64 and arm64. On Windows, download the zip from the release page.
set -eu

repo=cB-Sigma/wetsign
cmd=wetsign

fail() {
	echo "install: $*" >&2
	exit 1
}

get() { # get <url> <file>
	curl --proto '=https' --tlsv1.2 -fsSL -o "$2" "$1"
}

sha256() {
	if command -v sha256sum >/dev/null; then
		sha256sum <"$1" | cut -d' ' -f1
	else
		shasum -a 256 <"$1" | cut -d' ' -f1
	fi
}

# Everything runs from here, so a partly downloaded script does nothing.
main() {
	bindir=${BINDIR:-${HOME:?set HOME or BINDIR}/.local/bin}
	[ "$bindir" = / ] || bindir=${bindir%/}
	case $bindir in
	/*) ;;
	*) fail "BINDIR must be an absolute path (got \"$bindir\")" ;;
	esac
	command -v curl >/dev/null || fail "curl is required"
	command -v tar >/dev/null || fail "tar is required"
	command -v sha256sum >/dev/null || command -v shasum >/dev/null ||
		fail "sha256sum or shasum is required to check the download"

	version=${VERSION:-}
	if [ -z "$version" ]; then
		# /releases/latest redirects to /releases/tag/<version>; it never names a prerelease.
		version=$(curl --proto '=https' --tlsv1.2 -fsSLI -o /dev/null -w '%{url_effective}' \
			"https://github.com/$repo/releases/latest") ||
			fail "can't find the latest release; set VERSION, e.g. VERSION=v0.1.0"
		version=${version##*/}
	fi
	case $version in
	v*) ;;
	*) version=v$version ;;
	esac
	case $version in
	v*[!0-9A-Za-z.-]*) fail "invalid version \"$version\"" ;;
	v[0-9]*.[0-9]*.[0-9]*) ;;
	*) fail "can't tell which version to install (got \"$version\"); set VERSION, e.g. VERSION=v0.1.0" ;;
	esac

	case $(uname -s) in
	Linux) os=linux ;;
	Darwin) os=darwin ;;
	*) fail "no release archive for $(uname -s) here; see https://cb-sigma.github.io/wetsign/getting-started/install/" ;;
	esac
	case $(uname -m) in
	x86_64 | amd64) arch=amd64 ;;
	arm64 | aarch64) arch=arm64 ;;
	*) fail "no release binaries for $(uname -m)" ;;
	esac

	tmp=$(mktemp -d)
	stage=
	trap 'rm -rf "$tmp" ${stage:+"$stage"}' EXIT
	trap 'exit 129' HUP
	trap 'exit 130' INT
	trap 'exit 143' TERM
	base=https://github.com/$repo/releases/download/$version

	# GoReleaser names archives without the v: wetsign_0.1.0_linux_amd64.tar.gz
	f=${cmd}_${version#v}_${os}_${arch}.tar.gz
	echo "Installing wetsign $version ($os/$arch) to $bindir"
	get "$base/checksums.txt" "$tmp/checksums.txt" || fail "can't download $base/checksums.txt"
	get "$base/$f" "$tmp/$f" || fail "can't download $base/$f"
	want=$(awk -v f="$f" '$2 == f || $2 == "*" f { print $1; exit }' "$tmp/checksums.txt")
	[ -n "$want" ] || fail "$f is not listed in checksums.txt"
	[ "$(sha256 "$tmp/$f")" = "$want" ] || fail "checksum mismatch for $f"

	mkdir "$tmp/x"
	tar -xzf "$tmp/$f" -C "$tmp/x" "$cmd" || fail "$f has no $cmd in it"
	[ -f "$tmp/x/$cmd" ] || fail "$f has no $cmd in it"

	mkdir -p "$bindir" 2>/dev/null && [ -w "$bindir" ] ||
		fail "can't write to $bindir; set BINDIR, or: curl ... | sudo env BINDIR=$bindir sh"
	[ ! -d "$bindir/$cmd" ] || fail "$bindir/$cmd is a directory"
	# Copy into a new private directory beside the destination first, then
	# rename: the command is replaced in one step.
	stage=$(mktemp -d "$bindir/.wetsign-install.XXXXXX") || fail "can't write to $bindir"
	if ! cp "$tmp/x/$cmd" "$stage/$cmd" || ! chmod 0755 "$stage/$cmd"; then
		fail "can't copy to $bindir"
	fi
	mv -f "$stage/$cmd" "$bindir/$cmd"
	echo "  $bindir/$cmd"

	case ":$PATH:" in
	*":$bindir:"*) ;;
	*) echo "Add $bindir to your PATH, e.g. export PATH=\"$bindir:\$PATH\"" ;;
	esac
}

main "$@"
