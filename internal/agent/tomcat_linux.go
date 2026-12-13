package agent

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"golang.org/x/sys/unix"
)

var tomcatLabel = regexp.MustCompile(`^Tomcat [a-zA-Z0-9 ._:\[\]*()-]{1,313}$`)

// Only consume observations placed by the local administrator. The worker
// never runs Java, opens a service configuration or accepts a path over HTTP.
func tomcatSnapshot(dir string, now time.Time) *workerchan.Discovery {
	out := &workerchan.Discovery{Coverage: map[string]string{"tomcat": "unavailable"}, Uses: []workerchan.CertificateUse{}}
	name := filepath.Join(dir, "tomcat-inventory.json")
	fd, err := unix.Open(name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err == unix.ENOENT {
		out.Coverage["tomcat"] = "unsupported"
		return out
	}
	if err != nil {
		return out
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Uid != uint32(os.Geteuid()) || stat.Mode&0022 != 0 || stat.Nlink != 1 || stat.Mode&unix.S_IFMT != unix.S_IFREG {
		return out
	}
	info, err := f.Stat()
	if err != nil || info.ModTime().After(now) || now.Sub(info.ModTime()) >= 24*time.Hour {
		return out
	}
	data, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil || len(data) > 65536 || !workerchan.ValidReportJSON(data) {
		return out
	}
	var report struct {
		Coverage string `json:"coverage"`
		Uses     []struct {
			Place       string  `json:"place"`
			Fingerprint *string `json:"fingerprint"`
		} `json:"uses"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&report) != nil || dec.Decode(new(any)) != io.EOF || report.Uses == nil || len(report.Uses) > 64 {
		return out
	}
	switch report.Coverage {
	case "read", "partial", "truncated":
	default:
		return out
	}
	uses := []workerchan.CertificateUse{}
	for _, row := range report.Uses {
		if !tomcatLabel.MatchString(row.Place) || row.Fingerprint == nil || (*row.Fingerprint != "" && !agentrelease.ValidSHA256(*row.Fingerprint)) {
			return out
		}
		uses = append(uses, workerchan.CertificateUse{Provider: "tomcat", Place: row.Place, Fingerprint: *row.Fingerprint})
	}
	out.Coverage["tomcat"], out.Uses = report.Coverage, uses
	return out
}
