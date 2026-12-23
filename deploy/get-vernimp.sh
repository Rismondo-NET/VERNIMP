#!/bin/sh
# Installs VERNIMP on this server.
# The command that starts it is in docs/installation/README.md.
#
# It finds the newest release on GitHub, downloads it into a private folder,
# compares its size and SHA-256 with what GitHub publishes for it, and only
# then unpacks it and starts the guided installer. Until the installer shows
# its summary and you confirm it, nothing on the server is changed.
#
# What the comparison proves: the file is complete and is the one GitHub holds
# for this release. It does not protect against somebody who can publish
# releases in the VERNIMP repository.
#
# The whole script is one group that ends on the last line. A download that
# breaks off anywhere is a syntax error and runs nothing.
{
set -eu

page=https://github.com/Rismondo-NET/VERNIMP
repo=${page#https://github.com/}
api=https://api.github.com
# The only hosts a download may lead to.
asset_hosts='github.com release-assets.githubusercontent.com objects.githubusercontent.com'
stage_parent=/root
# In the private folder this script makes. Only a folder with it is deleted.
marker=.made-by-get-vernimp
state_file=/etc/vernimp/.install-state.json
trust_file=/etc/vernimp/release-keys.json
installed=/opt/vernimp/current/vernimp-installer
releases=/opt/vernimp/releases
removal=/opt/vernimp/vernimp-installer
lock_file=/run/vernimp-setup.lock
systemd_dir=/run/systemd/system
terminal=/dev/tty
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
LC_ALL=C
export LC_ALL
umask 077

stage=
proxy=

say() { printf '%s\n' "$*"; }

# fail WHAT [NEXT STEP]
fail() {
	printf '\nVERNIMP was not installed: %s\n' "$1" >&2
	[ $# -lt 2 ] || printf '%s\n' "$2" >&2
	printf 'Nothing on this server was changed.\n' >&2
	exit 1
}

usage() {
	cat <<'TEXT'
Usage: get-vernimp.sh [options]

  --version X.Y.Z         install this version instead of the newest one
  --proxy URL             reach GitHub through this proxy, for example
                          http://proxy.example.test:3128
  --archive FILE --sha256 HEX
                          install without a network connection from an archive
                          that is already here; HEX is the SHA-256 that the
                          release page on GitHub shows for it
  --help                  show this text

Every other option goes to the installer, for example --unattended, --listen,
--names, --data-dir, --open-firewall, --answers FILE and --verbose.
TEXT
}

# wipe FOLDER deletes the marker last: whatever a kill leaves is still known.
wipe() {
	rm -rf -- "$1"/*
	rm -rf -- "$1"
}

cleanup() {
	status=$?
	trap - EXIT
	if [ -n "$stage" ] && [ -d "$stage" ]; then
		wipe "$stage"
	fi
	exit "$status"
}

have() { command -v "$1" >/dev/null 2>&1; }

# packages NAME... prints how this system installs them.
packages() {
	if have apt-get; then
		say "Install it with: sudo apt-get install $*"
	elif have dnf; then
		say "Install it with: sudo dnf install $*"
	else
		say "Install these packages first: $*"
	fi
}

# json reads one JSON document and prints the plain values this script uses:
# those of the outermost object, and those of each object in its "assets". It
# follows the structure, so text inside the release notes cannot pass for a
# value. A value with an escape or an unexpected character is never printed.
json() {
	awk '
	function bad() { failed = 1; exit 1 }
	function value(v, k) {
		k = key[depth]
		if (depth == 1) { if (k ~ /^[a-z_]+$/ && v ~ /^[A-Za-z0-9._+-]+$/) print "top", k, v }
		else if (depth == 3 && kind[2] == "[" && key[1] == "assets" && k ~ /^(name|size|digest|state)$/) {
			if (v ~ /^[A-Za-z0-9._:+-]+$/) print "asset", count, k, v
		}
	}
	{ text = text $0 "\n" }
	END {
		if (failed) exit 1
		depth = 0
		while (1) {
			if (match(text, /^[ \t\r\n]+/)) text = substr(text, RLENGTH + 1)
			if (text == "") break
			c = substr(text, 1, 1)
			if (c == "{" || c == "[") {
				if (++depth > 60) bad()
				kind[depth] = c; key[depth] = ""; naming[depth] = (c == "{")
				if (depth == 3) count++
				text = substr(text, 2)
			} else if (c == "}" || c == "]") {
				if (depth < 1 || (c == "}") != (kind[depth] == "{")) bad()
				depth--
				text = substr(text, 2)
				if (depth == 0) closed = 1
			} else if (c == ",") {
				if (depth < 1) bad()
				naming[depth] = (kind[depth] == "{")
				text = substr(text, 2)
			} else if (c == ":") {
				if (depth < 1) bad()
				naming[depth] = 0
				text = substr(text, 2)
			} else if (c == "\"") {
				text = substr(text, 2); str = ""; plain = 1
				while (1) {
					if (!match(text, /["\\]/)) bad()
					if (RSTART > 1 && length(str) < 300) str = str substr(text, 1, RSTART - 1)
					c = substr(text, RSTART, 1)
					if (c == "\"") { text = substr(text, RSTART + 1); break }
					plain = 0
					text = substr(text, RSTART + 2)
				}
				if (depth < 1) bad()
				if (naming[depth]) key[depth] = plain ? str : "?"
				else if (plain) value(str)
			} else if (match(text, /^[A-Za-z0-9.+-]+/)) {
				if (depth < 1) bad()
				str = substr(text, 1, RLENGTH)
				text = substr(text, RLENGTH + 1)
				value(str)
			} else bad()
		}
		if (depth != 0 || !closed) exit 1
	}'
}

# top NAME reads a value of the outermost object from json output.
top() { awk -v k="$1" '$1 == "top" && $2 == k { print $3; exit }'; }

# asset NAME prints "size digest state" of the one asset with that name.
asset() {
	awk -v want="$1" '
	$1 == "asset" { v[$2, $3] = $4; if ($2 > n) n = $2 }
	END {
		for (i = 1; i <= n; i++) if (v[i, "name"] == want) { found++; at = i }
		if (found == 1) print v[at, "size"], v[at, "digest"], v[at, "state"]
	}'
}

allowed_host() {
	rest=${1#https://}
	[ "$rest" != "$1" ] || return 1
	host=${rest%%/*}
	for h in $asset_hosts; do
		[ "$host" != "$h" ] || return 0
	done
	return 1
}

# request URL FILE LIMIT makes one request without following redirects. It sets
# code (000 when there was no answer), location and problem.
request() {
	code=000
	location=
	problem=
	result=0
	if have curl; then
		set -- "$1" "$2" "$3" -q --silent --show-error --proto '=https' --tlsv1.2 --max-redirs 0 \
			--connect-timeout 20 --speed-limit 1000 --speed-time 60 --max-filesize "$3" \
			--header 'User-Agent: vernimp-setup' --output "$2" --write-out '%{http_code} %{redirect_url}'
		[ -z "$proxy" ] || set -- "$@" --proxy "$proxy"
		url=$1
		shift 3
		answer=$(curl "$@" -- "$url" 2>"$stage/error") || result=$?
		code=${answer%% *}
		location=${answer#* }
		case $result in
		0) ;;
		5 | 6) problem='the name of the server or of the proxy could not be resolved. Check DNS on this server.' ;;
		7) problem='no connection. Check the network, the firewall, or whether a proxy is needed (--proxy).' ;;
		28) problem='the connection was too slow or timed out. Check the network, or whether a proxy is needed (--proxy).' ;;
		35 | 51 | 58 | 60 | 77) problem='the certificate of the server could not be verified. Check the date of this server, install ca-certificates, and if a proxy inspects connections add its CA to the trusted ones of this system.' ;;
		63) problem='the file is larger than expected.' ;;
		*) problem=$(head -c 300 "$stage/error" | tr -c '[:print:]' ' ') ;;
		esac
	else
		url=$1
		set -- --no-config --server-response --https-only --secure-protocol=TLSv1_2 --max-redirect=0 --tries=2 --timeout=60 \
			--user-agent=vernimp-setup --output-document="$2"
		[ -z "$proxy" ] || set -- "$@" -e use_proxy=yes -e "https_proxy=$proxy"
		wget "$@" -- "$url" 2>"$stage/error" || result=$?
		code=$(awk '$1 ~ /^HTTP\// { c = $2 } END { print c ~ /^[0-9][0-9][0-9]$/ ? c : "000" }' "$stage/error")
		location=$(awk 'tolower($1) == "location:" { l = $2 } END { print l }' "$stage/error" | tr -d '\r')
		case $result in
		0 | 8) ;;
		4) problem='no connection. Check the network, DNS, the firewall, or whether a proxy is needed (--proxy).' ;;
		5) problem='the certificate of the server could not be verified. Check the date of this server, install ca-certificates, and if a proxy inspects connections add its CA to the trusted ones of this system.' ;;
		*) problem="the download failed (wget status $result)." ;;
		esac
	fi
	[ -z "$problem" ] || code=000
}

# download URL FILE LIMIT follows a release download to one of GitHub's hosts.
download() {
	target=$1
	hops=0
	while :; do
		allowed_host "$target" || fail "GitHub sent the download to an unexpected address, ${target%%\?*}."
		request "$target" "$2" "$3"
		case $code in
		200) return 0 ;;
		301 | 302 | 303 | 307 | 308)
			hops=$((hops + 1))
			[ "$hops" -le 3 ] && [ -n "$location" ] || fail 'GitHub redirected the download too often.'
			target=$location
			;;
		000) fail "the download from GitHub did not work: $problem" 'Run the same command again.' ;;
		*) fail "GitHub answered the download with status $code." 'Run the same command again in a few minutes.' ;;
		esac
	done
}

sum() { sha256sum <"$1" | cut -d ' ' -f 1; }

is_hash() {
	case $1 in
	*[!0-9a-f]*) return 1 ;;
	esac
	[ ${#1} -eq 64 ]
}

is_version() {
	case $1 in
	*[!0-9.]* | .* | *. | *..*) return 1 ;;
	*.*.*.*) return 1 ;;
	*.*.*) return 0 ;;
	esac
	return 1
}

# room KILOBYTES checks the free space for the download and its contents.
room() {
	free=$(df -Pk "$stage_parent" | awk 'NR == 2 { print $4 }')
	case $free in
	'' | *[!0-9]*) fail "the free space of $stage_parent could not be read." ;;
	esac
	[ "$free" -ge "$1" ] || fail "the disk with $stage_parent has $((free / 1024)) MB free and $(($1 / 1024)) MB are needed." 'Free some space and run the same command again.'
}

# folder makes the private folder of this run. One that a killed run left is
# deleted first, but only when this script made it. The lock says that no other
# run uses it.
folder() {
	own=$stage_parent/.vernimp-setup
	if [ -e "$own" ] || [ -L "$own" ]; then
		if [ ! -L "$own" ] && [ -d "$own" ] && [ -O "$own" ] && [ "$(stat -c %a -- "$own")" = 700 ] &&
			{ [ -f "$own/$marker" ] || rmdir -- "$own" 2>/dev/null; }; then
			wipe "$own"
		else
			fail "$own exists, and this script did not make it." 'Look at it, move it elsewhere, and run the same command again.'
		fi
		[ -e "$state_file" ] || say 'An earlier installation stopped before anything was set up. This one starts from the beginning.'
	fi
	mkdir -m 700 -- "$own" || fail "no private folder could be made in $stage_parent."
	stage=$own
	: >"$stage/$marker"
}

# start PROGRAM ARGUMENTS runs the installer; its result is the result. The
# installer inherits the lock: it holds also when this shell is killed.
start() {
	status=0
	if [ "$input" = /dev/stdin ]; then
		"$@" || status=$?
	else
		"$@" <"$input" || status=$?
	fi
	exit "$status"
}

# recorded looks at an earlier run and settles the version to continue with.
recorded() {
	[ -e "$state_file" ] || return 0
	values=$(json <"$state_file") || fail "the record of an earlier installation, $state_file, cannot be read." "Look at it before you continue."
	phase=$(printf '%s\n' "$values" | top phase)
	was=$(printf '%s\n' "$values" | top version)
	case $phase in
	installed)
		if [ -n "$version" ] && [ "$version" != "$was" ]; then
			fail "version $was is installed already, not $version." 'Newer versions are installed in the console, under Settings, Updates.'
		fi
		[ -n "$archive" ] || again=$releases/$was
		;;
	pending-init | initialized)
		if [ -n "$version" ] && [ "$version" != "$was" ]; then
			fail "the installation of version $was was interrupted, and it can only continue with that version." 'Run the command again without --version.'
		fi
		say "The installation of VERNIMP $was was interrupted. It continues now."
		if [ -z "$archive" ]; then
			is_version "$was" || fail "version $was is not a published release." 'Continue with the archive it was started from: --archive FILE --sha256 HEX'
			version=$was
		fi
		;;
	removing | purging)
		tool=$removal
		[ -x "$tool" ] || tool=$installed
		option=
		[ "$phase" = removing ] || option=' --purge'
		fail 'an earlier removal was interrupted.' "Finish it first: sudo $tool uninstall$option"
		;;
	removed) say 'The data of an earlier installation is still here. The new installation continues with it.' ;;
	*) fail "the record of an earlier installation, $state_file, is not known to this script." 'Look at it before you continue.' ;;
	esac
}

# from_github finds, downloads and checks the release.
from_github() {
	case $(uname -m) in
	x86_64 | amd64) ;;
	*) fail "releases are published for x86-64 processors, and this server has $(uname -m)." ;;
	esac
	have curl || have wget || fail 'curl or wget is needed for the download.' "$(packages curl ca-certificates)"
	if [ -n "$version" ]; then
		from="$api/repos/$repo/releases/tags/v$version"
	else
		from="$api/repos/$repo/releases/latest"
	fi
	say 'Looking for the release on GitHub ...'
	request "$from" "$stage/release.json" 4194304
	case $code in
	200) ;;
	000) fail "GitHub (${api#https://}) could not be reached: $problem" 'Without a connection use --archive FILE --sha256 HEX, see --help.' ;;
	404) fail "there is no release ${version:-yet} at $page/releases." ;;
	403 | 429) fail 'GitHub answers only a limited number of requests per hour from one network address, and the limit is reached.' "Try again in an hour, or download the archive from $page/releases on another computer and use --archive FILE --sha256 HEX." ;;
	*) fail "GitHub answered with status $code." 'Run the same command again in a few minutes.' ;;
	esac
	values=$(json <"$stage/release.json") || fail 'the answer from GitHub could not be read.' 'Run the same command again in a few minutes.'
	tag=$(printf '%s\n' "$values" | top tag_name)
	found=${tag#v}
	{ [ "$found" != "$tag" ] && is_version "$found"; } || fail 'GitHub named no usable version.'
	[ -z "$version" ] || [ "$version" = "$found" ] || fail "GitHub answered with version $found instead of $version."
	[ "$(printf '%s\n' "$values" | top draft)" = false ] || fail "version $found is not published yet."
	[ -n "$version" ] || [ "$(printf '%s\n' "$values" | top prerelease)" = false ] || fail "version $found is only a preview."
	version=$found
	name=vernimp-$version.tar.gz
	details=$(printf '%s\n' "$values" | asset "$name")
	size=${details%% *}
	state=${details##* }
	digest=${details#* }
	digest=${digest%% *}
	case $size in
	'' | *[!0-9]* | 0* | ??????????*) fail "release $version has no usable archive $name." ;;
	esac
	expected=${digest#sha256:}
	{ [ "$expected" != "$digest" ] && is_hash "$expected" && [ "$state" = uploaded ]; } ||
		fail "GitHub publishes no SHA-256 for $name, so the download could not be checked."
	room $((size / 1024 * 6 + 65536))
	say "Downloading VERNIMP $version ($((size / 1048576)) MB) ..."
	file=$stage/$name
	download "$page/releases/download/v$version/$name" "$file" "$size"
	got=$(wc -c <"$file" | tr -d ' ')
	[ "$got" = "$size" ] || fail "the download is incomplete: $got of $size bytes arrived." 'Run the same command again.'
	[ "$(sum "$file")" = "$expected" ] || fail 'the SHA-256 of the download is not the one GitHub publishes. The file was deleted.' "Run the same command again. If it happens again, do not install, and report it at $page/issues."
	say 'The download matches the SHA-256 that GitHub publishes.'
	# A server with release signing keys also checks the publisher's signature.
	if [ -e "$trust_file" ] && [ -z "$signed" ]; then
		signature=$name.sig.json
		[ -n "$(printf '%s\n' "$values" | asset "$signature")" ] || fail "this server accepts only signed releases, and $version has no signature."
		download "$page/releases/download/v$version/$signature" "$stage/$signature" 65536
	fi
}

# from_file checks an archive that is already on this server.
from_file() {
	[ -f "$archive" ] || fail "there is no file $archive."
	expected=$(printf '%s' "$given" | tr 'A-F' 'a-f')
	expected=${expected#sha256:}
	is_hash "$expected" || fail 'the value after --sha256 is not a SHA-256.' "It has 64 characters. The release page shows it beside the archive: $page/releases"
	bytes=$(wc -c <"$archive" | tr -d ' ')
	room $((bytes / 1024 * 6 + 65536))
	# Work on a private copy: what was checked is what is unpacked.
	file=$stage/vernimp.tar.gz
	cp -- "$archive" "$file"
	[ "$(sum "$file")" = "$expected" ] || fail "the SHA-256 of $archive is not the given one." 'Copy the archive and the value again. Do not install a file that does not match.'
	say 'The archive matches the given SHA-256.'
}

main() {
	version=
	archive=
	given=
	signed=
	answered=
	again=
	left=$#
	while [ "$left" -gt 0 ]; do
		option=$1
		shift
		left=$((left - 1))
		case $option in
		--version | --archive | --sha256 | --proxy)
			[ "$left" -gt 0 ] || fail "$option needs a value."
			case $option in
			--version) version=${1#v} ;;
			--archive) archive=$1 ;;
			--sha256) given=$1 ;;
			--proxy) proxy=$1 ;;
			esac
			shift
			left=$((left - 1))
			;;
		--help | -h)
			usage
			exit 0
			;;
		*)
			case $option in
			--unattended | --answers | --answers=*) answered=yes ;;
			--signature | --signature=*) signed=yes ;;
			esac
			set -- "$@" "$option"
			;;
		esac
	done
	[ -z "$version" ] || is_version "$version" || fail 'the version must look like 1.2.3.'
	case "${archive:+file}${given:+sum}" in
	file | sum) fail '--archive and --sha256 belong together.' ;;
	esac
	[ -z "$version" ] || [ -z "$archive" ] || fail '--version and --archive exclude each other: the archive has its version.' 'Leave out --version.'
	case $proxy in
	'') ;;
	*@*) fail 'a proxy address with a password would be visible to every account of this server.' 'Use a proxy without a password for this download, or --archive FILE --sha256 HEX.' ;;
	http://* | https://*) ;;
	*) fail 'the proxy must look like http://proxy.example.test:3128.' ;;
	esac

	[ "$(uname -s)" = Linux ] || fail 'VERNIMP runs on Linux.'
	[ "$(id -u)" = 0 ] || fail 'administrator rights are needed.' 'Put sudo before sh, as in the command in the installation guide, or run it as root.'
	[ -d "$systemd_dir" ] || fail 'this system does not run systemd, which starts the service.' 'Use a server or a container with Debian, Ubuntu or a RHEL family system and systemd.'
	missing=
	for tool in awk sha256sum tar gzip flock stat mkdir rmdir rm cp df tr cut wc; do
		have "$tool" || missing="$missing $tool"
	done
	[ -z "$missing" ] || fail "these programs are missing:$missing." "$(packages tar gzip coreutils util-linux gawk)"
	# Piped into sh, the script itself is the input; the questions need the terminal.
	input=/dev/stdin
	if [ ! -t 0 ]; then
		input=/dev/null
		if (: <"$terminal") 2>/dev/null; then
			input=$terminal
		elif [ -z "$answered" ]; then
			fail 'there is no terminal for the questions.' 'Add --unattended to install with the proposed values, or --answers FILE.'
		fi
	fi

	exec 9>"$lock_file"
	flock -n 9 || fail 'another VERNIMP installation is running on this server.' 'Wait until it has finished.'
	trap cleanup EXIT
	trap 'exit 129' HUP
	trap 'exit 130' INT
	trap 'exit 143' TERM
	recorded
	if [ -n "$again" ]; then
		# The installed program compares, and completes what was left open.
		[ -x "$again/vernimp-installer" ] || fail "version $was is installed already, but its program is missing in $again." 'Restore /opt/vernimp from a backup of this server.'
		start "$again/vernimp-installer" install --release "$again" "$@"
	fi
	folder

	if [ -n "$archive" ]; then from_file; else from_github; fi

	tar -xzf "$file" -C "$stage" --no-same-owner --no-same-permissions || fail 'the archive could not be unpacked.' 'Check the free space and run the same command again.'
	release=$stage/vernimp-release
	[ -x "$release/vernimp-installer" ] || fail 'the archive holds no VERNIMP installer.'
	set -- install --release "$release" --archive "$file" --expect-sha256 "$expected" "$@"
	[ -z "${signature:-}" ] || set -- "$@" --signature "$stage/$signature"
	start "$release/vernimp-installer" "$@"
}

main "$@"
exit
}
