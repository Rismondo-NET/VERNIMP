package main

import (
	"bytes"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	trustPlanLimit  = 1 << 20
	trustPEMLimit   = 4 << 20
	trustBlockLimit = 1024
)

var (
	trustProfileID   = regexp.MustCompile(`^[a-zA-Z0-9_./-]{1,128}$`)
	trustFingerprint = regexp.MustCompile(`^[a-fA-F0-9]{64}$`)
	errTrustPlan     = errors.New("invalid CA plan or comparison limit exceeded, download a fresh CA plan")
	errTrustPEM      = errors.New("expected 1 to 1024 public CA certificates in PEM format without headers, keys or other data")
)

// The console projects only the CA paths from its existing change-plan snapshot.
type trustPlan struct {
	ID          string            `json:"id"`
	AsOf        time.Time         `json:"asOf"`
	Incomplete  *bool             `json:"incomplete"`
	Generations []trustGeneration `json:"generations"`
}

type trustGeneration struct {
	ProfileID  string    `json:"profileId"`
	Generation int       `json:"generation"`
	Kind       string    `json:"kind"`
	Active     *bool     `json:"active"`
	Incomplete *bool     `json:"incomplete"`
	Chain      []trustCA `json:"chain"`
}

type trustCA struct {
	Fingerprint string    `json:"fingerprint"`
	NotBefore   time.Time `json:"notBefore"`
	NotAfter    time.Time `json:"notAfter"`
}

func runCompareTrust(args []string, out io.Writer) error {
	if len(args) != 2 {
		return errors.New("usage: vernimpd compare-trust ca-plan.json client-cas.pem")
	}
	raw, err := readTrustFile(args[0], trustPlanLimit)
	if err != nil {
		return errors.New("use a regular CA plan file in this directory (up to 1 MiB)")
	}
	var plan trustPlan
	if json.Unmarshal(raw, &plan, json.RejectUnknownMembers(true)) != nil || !plan.valid() {
		return errTrustPlan
	}
	data, err := readTrustFile(args[1], trustPEMLimit)
	if err != nil {
		return errors.New("use a regular CA inventory file in this directory (up to 4 MiB)")
	}
	defer clear(data)
	inventory, err := readTrustInventory(data)
	if err != nil {
		return err
	}
	return plan.report(out, inventory)
}

func readTrustFile(name string, limit int64) ([]byte, error) {
	if !filepath.IsLocal(name) || filepath.Base(name) != name {
		return nil, errors.New("expected a local file name")
	}
	info, err := os.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("invalid input file")
	}
	file, err := os.OpenInRoot(".", name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) != info.Size() {
		return nil, errors.New("could not read a stable input file")
	}
	return data, nil
}

func (p trustPlan) valid() bool {
	if !trustProfileID.MatchString(p.ID) || p.AsOf.IsZero() || p.Incomplete == nil || len(p.Generations) == 0 || len(p.Generations) > 1024 {
		return false
	}
	type identity struct {
		profile string
		number  int
	}
	seen := map[identity]bool{}
	selected := false
	for _, g := range p.Generations {
		id := identity{g.ProfileID, g.Generation}
		if !trustProfileID.MatchString(g.ProfileID) || g.Generation < 1 || seen[id] || g.Active == nil || len(g.Chain) > 32 {
			return false
		}
		seen[id] = true
		selected = selected || g.ProfileID == p.ID
	}
	return selected
}

// The general PEM reader tolerates unrelated blocks. Here every input byte
// must belong to a public CA certificate or separating whitespace. Isolate
// each block first so pem.Decode cannot skip a malformed prefix.
func readTrustInventory(data []byte) (map[string]*x509.Certificate, error) {
	const begin, end = "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"
	certs := map[string]*x509.Certificate{}
	rest := bytes.TrimSpace(data)
	for n := 0; len(rest) > 0; n++ {
		head, tail, ok := bytes.Cut(rest, []byte(end))
		if n >= trustBlockLimit || !ok || !bytes.HasPrefix(head, []byte(begin)) ||
			bytes.Contains(head[len(begin):], []byte("-----BEGIN")) {
			return nil, errTrustPEM
		}
		block, extra := pem.Decode(rest[:len(head)+len(end)])
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(extra) != 0 {
			return nil, errTrustPEM
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA || !cert.BasicConstraintsValid {
			return nil, errTrustPEM
		}
		certs[pki.Fingerprint(cert)] = cert
		rest = bytes.TrimSpace(tail)
	}
	if len(certs) == 0 {
		return nil, errTrustPEM
	}
	return certs, nil
}

func (p trustPlan) report(out io.Writer, inventory map[string]*x509.Certificate) error {
	var report strings.Builder
	fmt.Fprintf(&report, "CA %s at %s | Distinct public CA certificates in file (%d) | Client trust unknown. Test representative clients.\n",
		p.ID, p.AsOf.UTC().Format(time.RFC3339Nano), len(inventory))
	gap := *p.Incomplete
	if gap {
		report.WriteString("Incomplete plan. Other dependencies may be missing.\n")
	}
	for _, g := range p.Generations {
		state := "previous"
		if *g.Active {
			state = "active"
		}
		result, found := g.compare(p.AsOf, inventory)
		fmt.Fprintf(&report, "%s generation %d (%s) | %s\n", g.ProfileID, g.Generation, state, result)
		gap = gap || !found
	}
	if _, err := io.WriteString(out, report.String()); err != nil {
		return err
	}
	if gap {
		return errors.New("review missing or unclear evidence before switching")
	}
	return nil
}

func (g trustGeneration) compare(at time.Time, inventory map[string]*x509.Certificate) (string, bool) {
	// At activation a subordinate's ordered path ends at the self-signed
	// root. A truncated path must never promote an intermediate to anchor.
	if g.Incomplete == nil || *g.Incomplete ||
		!(g.Kind == store.IssuingRoot && len(g.Chain) == 1 || g.Kind == store.IssuingSubordinate && len(g.Chain) >= 2) {
		return "Unclear. Review the incomplete CA path in the plan.", false
	}
	seen := map[string]bool{}
	intermediatePresent := false
	valid := true
	for i, ca := range g.Chain {
		fp := strings.ToLower(ca.Fingerprint)
		if !trustFingerprint.MatchString(ca.Fingerprint) || seen[fp] {
			return "Unclear. The path has a missing, invalid or repeated SHA-256 fingerprint.", false
		}
		seen[fp] = true
		if i < len(g.Chain)-1 && inventory[fp] != nil {
			intermediatePresent = true
		}
		if ca.NotBefore.IsZero() || at.Before(ca.NotBefore) || !at.Before(ca.NotAfter) {
			valid = false
		}
	}
	root := strings.ToLower(g.Chain[len(g.Chain)-1].Fingerprint)
	cert := inventory[root]
	result := "Root missing from file"
	if cert != nil {
		if !bytes.Equal(cert.RawIssuer, cert.RawSubject) || cert.CheckSignatureFrom(cert) != nil {
			return "Unclear. The matching certificate is not a confirmed self-signed root. SHA-256 " + root, false
		}
		result = "Root present in file"
		if at.Before(cert.NotBefore) || !at.Before(cert.NotAfter) {
			valid = false
		}
	} else if intermediatePresent {
		result += ". Matching intermediates do not establish root presence"
	}
	result += ". SHA-256 " + root
	if !valid {
		return "Unclear. Check CA path validity at the plan time. " + result, false
	}
	return result, cert != nil
}
