package httpapi

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"

	vernimp "github.com/Rismondo-NET/VERNIMP"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// setupName is the name of the setup program for one address and root. The
// program is the same file on every server, so that its SHA-256 can be compared
// and allowed: only its name says where it finds the settings. Read-SetupName in
// Steps.ps1 reads it. A name cannot hold the colons of an IPv6 address, and
// Windows knows this form for them. An address that makes the name too long is
// left out: setup then asks for it, under a name of its own that never reads a
// settings file beside it. The console shows the names from here.
func setupName(name, port, root string) string {
	name = strings.ToLower(name)
	if strings.Contains(name, ":") {
		name = strings.ReplaceAll(name, ":", "-") + ".ipv6-literal.net"
	}
	if file := fmt.Sprintf("VERNIMP-Setup_%s_%s_%s.exe", name, port, root[:shortRoot]); len(file) <= maxSetupName {
		return file
	}
	return "VERNIMP-Setup-Manual.exe"
}

// maxSetupName leaves room in the 255 characters of a file name for what a
// browser adds, like " (1)" or ".crdownload", and in the 260 of a path for a
// folder.
const maxSetupName = 200

// setupNames are the names of the setup program for the addresses of agents.
func (s *Server) setupNames(names []string, ca InternalCA) map[string]string {
	out := map[string]string{}
	for _, name := range names {
		out[name] = setupName(name, s.WorkerPort, ca.Fingerprint())
	}
	return out
}

// shortRoot is how much of the SHA-256 of a root selects its settings.
const shortRoot = 16

// workerSetupPath serves setup on a new computer: see serveSetup.
const workerSetupPath = "setup/"

// maxSetupDownloads bounds how many computers fetch a program at once. Nobody
// has signed in there, and each download can hold its connection for minutes.
const maxSetupDownloads = 32

// linuxSetup is the shell script behind the line for Linux. The console shows
// its SHA-256 in that line. The script names the digest of the program, the
// address and the root, so nothing it loads is trusted because of where it came
// from. It holds nothing secret and is the same for everybody who asks.
func (s *Server) linuxSetup(name string, ca InternalCA) (string, error) {
	config, err := s.agentSetup(name, ca)
	if err != nil {
		return "", err
	}
	if s.Service == nil || s.Service.Workers == nil {
		return "", errBadRequest
	}
	var version string
	var machines strings.Builder
	for _, p := range agentPlatforms {
		machine := map[string]string{"linux-amd64": "x86_64|amd64", "linux-arm64": "aarch64|arm64"}[p.key]
		if machine == "" {
			continue
		}
		if a, err := s.Service.Workers.Releases().LatestFor(p.key); err == nil {
			version = a.Version
			fmt.Fprintf(&machines, "%s) file=%s sum=%s ;;\n", machine, strings.TrimPrefix(p.key, "linux-"), a.SHA256)
		}
	}
	if version == "" {
		return "", fmt.Errorf("%w: this release has no agent for Linux", errBadRequest)
	}
	source, exact := vernimp.SourceOf(version)
	if !exact {
		source = "see /legal/ in the console"
	}
	origin := "https://" + net.JoinHostPort(strings.ToLower(name), s.WorkerPort)
	return strings.NewReplacer("@VERSION@", version, "@SOURCE@", source, "@MACHINES@", strings.TrimSuffix(machines.String(), "\n"),
		"@URL@", origin+workerPrefix+workerSetupPath+ca.Fingerprint(), "@ORIGIN@", origin, "@ROOT@", ca.Fingerprint(), "@CONFIG@", string(config)).Replace(linuxSetupScript), nil
}

// The script has no newline at its end: $(...) in the line would drop it, and
// the digest would no longer match. /tmp often forbids running programs, so the
// program waits beside its later place.
const linuxSetupScript = `# Installs the VERNIMP agent @VERSION@ for @ORIGIN@
# Free software (AGPL-3.0). Source: @SOURCE@
set -eu
umask 077
stop() { echo "VERNIMP: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || stop "Run this as root."
for tool in curl sha256sum; do
  command -v "$tool" >/dev/null || stop "$tool is missing. Install it, then run the line again. Nothing was installed."
done
case "$(uname -m)" in
@MACHINES@
*) stop "This server has no agent for $(uname -m)." ;;
esac
dir=$(mktemp -d /usr/local/lib/vernimp-setup.XXXXXX)
trap 'rm -rf -- "$dir"' EXIT
trap 'exit 1' HUP INT TERM
cd "$dir"
if [ "${1:-}" = --ask-code ]; then
  shift
  [ -t 0 ] || stop "Nobody can enter a code here. Use --code-file instead."
  printf 'Code from VERNIMP (not shown): '
  trap 'stty echo; rm -rf -- "$dir"' EXIT
  stty -echo
  read -r code
  stty echo
  echo
  printf '%s\n' "$code" > code
  set -- "$@" --code-file "$dir/code"
fi
given=
for argument in "$@"; do
  case "$argument" in --hostname|--hostname=*) given=1 ;; esac
done
# An agent that is here already keeps its name.
if [ -z "$given" ] && [ ! -e /etc/vernimp-agent/config.json ]; then
  name=$( { hostname -f || uname -n; } 2>/dev/null | tr 'A-Z' 'a-z')
  name=${name%.}
  case "$name" in
  localhost*|*[!a-z0-9.-]*) name= ;;
  *.*) ;;
  *) name= ;;
  esac
  if [ -z "$name" ]; then
    [ -t 0 ] || stop "This computer does not know its complete DNS name. Add --hostname NAME."
    printf 'Complete DNS name of this computer, for example web01.example.com: '
    read -r name
  fi
  set -- --hostname "$(printf %s "$name" | tr 'A-Z' 'a-z')" "$@"
fi
cat > vernimp-setup.json <<'VERNIMP'
@CONFIG@
VERNIMP
curl -fsSk --retry 5 -o vernimp-agent "@URL@.$file" || stop "The agent could not be loaded from @ORIGIN@."
echo "$sum  vernimp-agent" | sha256sum -c - >/dev/null 2>&1 || stop "The loaded agent is not the one of this server. Nothing was installed."
chmod 700 vernimp-agent
./vernimp-agent install --setup ./vernimp-setup.json --silent --root-sha256 @ROOT@ "$@"`

// linuxSetups lists the digest of the script for each address of the server.
func (s *Server) linuxSetups(names []string, ca InternalCA) map[string]string {
	out := map[string]string{}
	for _, name := range names {
		if script, err := s.linuxSetup(name, ca); err == nil {
			out[name] = fmt.Sprintf("%x", sha256.Sum256([]byte(script)))
		}
	}
	return out
}

// serveSetup answers a computer that has no agent yet and so no identity. want
// is the public SHA-256 of a root, for the Linux script, that and a processor,
// for the Linux program, or the start of it and "json", for the settings that
// the Windows setup reads. Only somebody who knows a root learns that it is
// served here. Everything it sends is public.
func (s *Server) serveSetup(w http.ResponseWriter, r *http.Request, want string) {
	if s.setupDownloads.Add(1) > maxSetupDownloads {
		s.setupDownloads.Add(-1)
		w.Header().Set("Retry-After", "10")
		writeError(w, http.StatusServiceUnavailable, "too many computers load the agent now")
		return
	}
	defer s.setupDownloads.Add(-1)
	missing := func() { writeError(w, http.StatusNotFound, "not found") }
	root, kind, more := strings.Cut(want, ".")
	settings := kind == "json" && len(root) == shortRoot
	if s.splitEdge() {
		if s = s.agentCell(r.Context(), s.AgentRoots.TenantOf(root)); s == nil {
			missing()
			return
		}
	}
	ca := s.agentCA()
	if ca == nil || (ca.Fingerprint() != root && !(settings && strings.HasPrefix(ca.Fingerprint(), root))) || s.Service == nil || s.Service.Workers == nil {
		missing()
		return
	}
	name := r.Host
	if host, _, err := net.SplitHostPort(name); err == nil {
		name = host
	}
	name = strings.ToLower(strings.Trim(name, "[]"))
	config, err := s.agentSetup(name, ca)
	if err != nil { // not a name that agents can use
		missing()
		return
	}
	if settings {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(config)
		return
	}
	if !more {
		script, err := s.linuxSetup(name, ca)
		if err != nil {
			missing()
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, script)
		return
	}
	catalog := s.Service.Workers.Releases()
	for _, p := range agentPlatforms {
		if p.key == "" || p.key != "linux-"+kind {
			continue
		}
		a, err := catalog.LatestFor(p.key)
		if err != nil {
			break
		}
		f, err := catalog.Open(a)
		if err != nil {
			writeError(w, http.StatusConflict, "the installed agent does not match its release")
			return
		}
		defer f.Close()
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(f.Size, 10))
		// As for an update: a slow line needs longer than the other answers.
		_ = http.NewResponseController(w).SetWriteDeadline(s.Service.Clock.Now().Add(workerchan.AgentUpdateLeaseDuration))
		_, _ = io.CopyN(w, f, f.Size)
		return
	}
	missing()
}
