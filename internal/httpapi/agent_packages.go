package httpapi

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"

	vernimp "github.com/Rismondo-NET/VERNIMP"
	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	worker "github.com/Rismondo-NET/VERNIMP/worker/windows"
)

// The setup program travels inside the release-verified server. No separate
// executable is added to the updater's filesystem or manifest allowlists.
//
//go:embed installers
var setupFiles embed.FS

type windowsKit struct {
	agentHash string
	setupHash string
	program   []byte
}

func readWindowsKit(files fs.FS) windowsKit {
	names, err := fs.Glob(files, "installers/*.exe")
	if err != nil || len(names) != 1 {
		return windowsKit{}
	}
	hash := strings.TrimSuffix(strings.TrimPrefix(names[0], "installers/"), ".exe")
	if !agentrelease.ValidSHA256(hash) {
		return windowsKit{}
	}
	data, err := fs.ReadFile(files, names[0])
	if err != nil || len(data) > agentrelease.MaxBinary || !bytes.HasPrefix(data, []byte("MZ")) {
		return windowsKit{}
	}
	return windowsKit{hash, fmt.Sprintf("%x", sha256.Sum256(data)), data}
}

func (kit windowsKit) digest(a agentrelease.Artifact) string {
	if a.Platform != "" || a.SHA256 != kit.agentHash {
		return ""
	}
	return kit.setupHash
}

var setupKit = readWindowsKit(setupFiles)

type agentPackageInfo struct {
	Platform    string `json:"platform"`
	Version     string `json:"version"`
	Binary      string `json:"binary"`
	SHA256      string `json:"binary_sha256"`
	SetupSHA256 string `json:"setup_sha256,omitempty"`
	Source      string `json:"source,omitempty"`
}

var agentPlatforms = []struct{ slug, key, file string }{
	{"windows-amd64", "", agentrelease.Binary},
	{"linux-amd64", "linux-amd64", agentrelease.LinuxAMD64},
	{"linux-arm64", "linux-arm64", agentrelease.LinuxARM64},
}

func (s *Server) availablePackages(c *call) []agentPackageInfo {
	var out []agentPackageInfo
	catalog, err := s.as(c).AgentPackages()
	if err != nil {
		return nil
	}
	for _, p := range agentPlatforms {
		if a, err := catalog.LatestFor(p.key); err == nil {
			source, exact := vernimp.SourceOf(a.Version)
			if !exact {
				source = "" // the console then links to /legal/, which says so
			}
			out = append(out, agentPackageInfo{p.slug, a.Version, p.file, a.SHA256, setupKit.digest(a), source})
		}
	}
	return out
}

// sourceAndLicenses tells whoever receives an agent where its source is
// (AGPL-3.0, section 6).
const sourceAndLicenses = "SOURCE-AND-LICENSES.txt"

const agentPackagePath = "/api/v1/agent-packages/{platform}"

// The caller can only select a name covered by this instance's current
// worker certificate. Never derive an origin from Host or proxy headers.
func (s *Server) agentSetup(name string, ca InternalCA) ([]byte, error) {
	port, err := strconv.ParseUint(s.WorkerPort, 10, 16)
	if err != nil || port == 0 || s.WorkerNames == nil || ca == nil {
		return nil, fmt.Errorf("%w: the private worker listener and the root for agents must be available", lifecycle.ErrConflict)
	}
	if !slices.Contains(s.WorkerNames(), name) {
		return nil, fmt.Errorf("%w: reload Agents and choose an address of the current certificate for agents", errBadRequest)
	}
	root := ca.CertificatePEM()
	certs, err := pki.ParseCertificatesPEM(root)
	if err != nil || len(certs) != 1 || len(root) > 16<<10 || certs[0].CheckSignatureFrom(certs[0]) != nil || pki.Fingerprint(certs[0]) != ca.Fingerprint() {
		return nil, fmt.Errorf("%w: could not verify the root for agents", lifecycle.ErrConflict)
	}
	return json.Marshal(struct {
		Version    int    `json:"version"`
		ServerURL  string `json:"serverUrl"`
		RootPEM    string `json:"rootPem"`
		RootSHA256 string `json:"rootSha256"`
	}{1, "https://" + net.JoinHostPort(strings.ToLower(name), strconv.Itoa(int(port))), string(root), pki.Fingerprint(certs[0])})
}

// Only the running release, embedded public bootstrap files and optional
// public installation settings are eligible. Enrollment is always separate.
func (s *Server) agentPackage(c *call) (int, any, error) {
	if s.splitEdge() {
		// The role is the person's in the active tenant. That tenant's agents
		// connect to the installation's one worker listener and trust the
		// tenant's root.
		cell := s.boundCell(c)
		if cell == nil {
			return s.tenantUnavailable(c, c.tenant.ActiveTenantID)
		}
		s = cell
	}
	ca := s.agentCA()
	if c.r.URL.Query().Get("format") == "root" {
		if ca == nil {
			return failed(store.ErrNotFound)
		}
		c.w.Header().Set("Content-Disposition", `attachment; filename="vernimp-agent-root.pem"`)
		return http.StatusOK, rawBody{contentType: "application/x-pem-file", data: ca.CertificatePEM()}, nil
	}
	catalog, err := s.as(c).AgentPackages()
	if err != nil {
		return failed(err)
	}
	for _, p := range agentPlatforms {
		if p.slug != c.r.PathValue("platform") {
			continue
		}
		a, err := catalog.LatestFor(p.key)
		if err != nil {
			return failed(store.ErrNotFound)
		}
		binary, err := catalog.Read(a)
		if err != nil {
			return failed(fmt.Errorf("%w: agent executable unavailable or inconsistent with the installed manifest. Verify the installed release before downloading again", lifecycle.ErrConflict))
		}
		query := c.r.URL.Query()
		var config []byte
		switch query.Get("format") {
		case "configured", "setup":
			if query.Get("format") == "setup" && p.key != "" {
				return failed(fmt.Errorf("%w: a setup program exists for Windows only", errBadRequest))
			}
			if p.key == "" && setupKit.digest(a) == "" {
				return failed(store.ErrNotFound)
			}
			if len(query["workerName"]) != 1 || len(query["format"]) != 1 {
				return failed(fmt.Errorf("%w: select one address for agents", errBadRequest))
			}
			config, err = s.agentSetup(query.Get("workerName"), ca)
			if err != nil {
				return failed(err)
			}
			if query.Get("format") == "setup" {
				c.w.Header().Set("Content-Disposition", `attachment; filename="`+setupName(query.Get("workerName"), s.WorkerPort, ca.Fingerprint())+`"`)
				c.w.Header().Set("Cache-Control", "private, no-store")
				return http.StatusOK, rawBody{contentType: "application/octet-stream", data: setupKit.program}, nil
			}
		case "exe":
			if setupKit.digest(a) == "" {
				return failed(store.ErrNotFound)
			}
			c.w.Header().Set("Content-Disposition", `attachment; filename="vernimp-agent-`+a.Version+`-windows-amd64.exe"`)
			c.w.Header().Set("Cache-Control", "private, no-store")
			return http.StatusOK, rawBody{contentType: "application/octet-stream", data: setupKit.program}, nil
		case "", "zip":
		default:
			return failed(fmt.Errorf("%w: choose zip, exe, setup, configured or root", errBadRequest))
		}
		var buf, sums bytes.Buffer
		z := zip.NewWriter(&buf)
		write := func(name string, data []byte) error {
			header := &zip.FileHeader{Name: name, Method: zip.Store}
			if p.key != "" && name == p.file {
				header.SetMode(0755)
			}
			f, err := z.CreateHeader(header)
			if err != nil {
				return err
			}
			if name != "SHA256SUMS" {
				fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256(data), name)
			}
			_, err = f.Write(data)
			return err
		}
		file := p.file
		suffix := ""
		if config != nil {
			suffix = "-setup"
			if p.key == "" {
				file, binary = "VERNIMP-Setup.exe", setupKit.program
			}
			if err := write("vernimp-setup.json", config); err != nil {
				return failed(err)
			}
		}
		if err := write(file, binary); err != nil {
			return failed(err)
		}
		if p.key == "" && config == nil {
			for _, files := range []fs.FS{worker.Files, worker.SetupFiles} {
				entries, err := fs.ReadDir(files, ".")
				if err != nil {
					return failed(err)
				}
				for _, entry := range entries {
					data, err := fs.ReadFile(files, entry.Name())
					if err != nil {
						return failed(err)
					}
					if err := write(entry.Name(), data); err != nil {
						return failed(err)
					}
				}
			}
		}
		var legal bytes.Buffer
		if err := vernimp.WriteLicenses(&legal, a.Version); err != nil {
			return failed(err)
		}
		if err := write(sourceAndLicenses, legal.Bytes()); err != nil {
			return failed(err)
		}
		if err := write("SHA256SUMS", sums.Bytes()); err != nil {
			return failed(err)
		}
		if err := z.Close(); err != nil {
			return failed(err)
		}
		c.w.Header().Set("Content-Disposition", `attachment; filename="vernimp-agent-`+a.Version+"-"+p.slug+suffix+`.zip"`)
		c.w.Header().Set("Cache-Control", "private, no-store")
		return http.StatusOK, rawBody{contentType: "application/zip", data: buf.Bytes()}, nil
	}
	return failed(store.ErrNotFound)
}
