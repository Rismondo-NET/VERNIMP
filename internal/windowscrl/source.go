package windowscrl

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Source is reconstructed from tenant data for review, before the read and
// before publication. A review digest never supplies a network address.
type Source struct {
	Signer                      *x509.Certificate
	Base, Delta                 string
	Unread                      []string
	Review, BaseReview, Problem string
	Key                         string
	Members                     []Member
	// Points are the addresses in the newest usable certificate, of any kind.
	// A list that names its own scope must share one of them.
	Points []string
	// Certificate is the HTTP address in the certificate. Own says that Base is
	// the administrator's address instead.
	Certificate string
	Own         bool
	// Approved says that an administrator allowed Delta on another server.
	Approved bool
	saved    []string // what a review digest covers besides the address
}

const issued = ` FROM versions v JOIN adcs_requests r ON r.job_id=v.order_id
 JOIN certificates c ON c.id=v.certificate_id
 WHERE r.ca_profile_id=? AND r.state='issued' AND COALESCE(v.ca_profile_id,c.ca_profile_id)=r.ca_profile_id`

type Member struct{ ID, Serial string }

// Discover selects the newest eligible issued certificate for each issuer
// key. No request extension supplies an address. Already matched immutable
// versions need no repeat chain validation once their source has been found.
func Discover(ctx context.Context, q store.Querier, ca store.CAProfile, now time.Time) ([]Source, error) {
	if ca.Source != store.CASourceADCS || !ca.Retired.IsZero() {
		return nil, store.ErrNotFound
	}
	rows, err := q.QueryContext(ctx, `SELECT v.id,v.serial,v.leaf_pem,v.chain_pem,r.csr_der,
 COALESCE((SELECT signer FROM adcs_revocation_evidence WHERE version_id=v.id),'')`+issued+` ORDER BY v.created_ms DESC,v.rowid DESC`, ca.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var sources []Source
	byKey := map[string]int{}
	problem := "Issue a certificate with this CA to see where it publishes its lists."
	for rows.Next() {
		var member Member
		var leafPEM, chainPEM, known string
		var csr []byte
		if err := rows.Scan(&member.ID, &member.Serial, &leafPEM, &chainPEM, &csr, &known); err != nil {
			return nil, err
		}
		if i, ok := byKey[known]; ok && sources[i].BaseReview != "" {
			sources[i].Members = append(sources[i].Members, member)
			continue
		}
		leaf, issuer := issuerOf(leafPEM, chainPEM, ca.IssuerRootsPEM, now)
		if !canSign(issuer) || leaf.SerialNumber.Text(16) != member.Serial {
			problem = "Check the trust anchors, issuer and serial number of the issued certificates."
			continue
		}
		key := KeyID(issuer)
		i, ok := byKey[key]
		if !ok {
			i = len(sources)
			byKey[key] = i
			sources = append(sources, Source{Key: key, Signer: issuer, saved: []string{ca.ID, ca.Environment, ca.IssuerRootsPEM, key}})
		}
		src := &sources[i]
		src.Members = append(src.Members, member)
		if src.BaseReview != "" {
			continue
		}
		request, err := x509.ParseCertificateRequest(csr)
		if err != nil || requestsPoints(request) {
			src.Problem = "Use a certificate whose CA supplied the list addresses independently of the request."
			continue
		}
		base, err := DistributionURLs(leaf)
		if err != nil {
			src.Problem = "Ask the CA administrator for direct, full-list HTTP addresses."
			continue
		}
		src.Unread = nil
		src.Base = src.selectHTTP(base)
		if src.Base != "" || src.Points == nil {
			src.Points = base
		}
		if src.Base == "" {
			src.Problem = "Ask the CA administrator to include a full-list HTTP address in issued certificates."
			continue
		}
		src.Problem = ""
		src.Signer = issuer
		src.Certificate = src.Base
		src.Review = src.review(src.Base)
		src.BaseReview = src.Review
	}
	if len(sources) == 0 {
		sources = []Source{{Problem: problem}}
	}
	return sources, rows.Err()
}

func (s Source) review(address string) string {
	return digest([]byte(store.JSONString(append(slices.Clone(s.saved), address))))
}

// For applies what is saved for this key: the administrator's own address, the
// delta address from the last full list, and the approval of that one.
func (s Source) For(st Status) Source {
	if st.Address != "" && s.Key != "" && s.Signer != nil {
		s.Base, s.Own, s.Problem = st.Address, true, ""
		s.BaseReview = s.review(st.Address)
		s.Review = s.BaseReview
	}
	if s.BaseReview != "" && s.BaseReview == st.BaseReview {
		s = s.WithDelta(st.Freshest)
		s.Approved = s.Delta != "" && s.Review == st.Review
	}
	return s
}

// Same reports whether a result read from s still belongs to o.
func (s Source) Same(o Source) bool {
	return s.Key == o.Key && s.BaseReview == o.BaseReview && slices.Equal(s.Points, o.Points)
}

// WithDelta binds only an address learned from a verified base to its review.
// One on the server of the full list comes first.
func (s Source) WithDelta(addresses []string) Source {
	s.Unread = slices.Clone(s.Unread)
	s.Delta = ""
	for _, addr := range addresses {
		if usable(addr) && sameServer(addr, s.Base) {
			s.Delta = addr
			break
		}
	}
	if s.Delta == "" {
		s.Delta = s.selectHTTP(addresses)
	} else {
		for _, addr := range addresses {
			if addr != s.Delta {
				s.Unread = append(s.Unread, addr)
			}
		}
	}
	if s.Delta != "" && s.BaseReview != "" {
		s.Review = digest([]byte(store.JSONString([]string{s.BaseReview, s.Delta})))
	}
	return s
}

// NeedsReview reports a delta address that waits for an administrator.
func (s Source) NeedsReview() bool { return s.Delta != "" && !s.Approved && !s.ownServer() }

func (s Source) ownServer() bool { return sameServer(s.Delta, s.Base) }

func sameServer(a, b string) bool {
	server := func(addr string) string {
		u, err := url.Parse(addr)
		if err != nil || u.Scheme != "http" || u.Hostname() == "" {
			return ""
		}
		port := u.Port()
		if port == "" {
			port = "80"
		}
		return strings.ToLower(u.Hostname()) + " " + port
	}
	at := server(a)
	return at != "" && at == server(b)
}

// Mark changes whenever Discover could find something else: with a newer
// issued version, other trust anchors or another environment.
func Mark(ctx context.Context, q store.Querier, ca store.CAProfile) (string, error) {
	var newest string
	err := q.QueryRowContext(ctx, `SELECT COALESCE((SELECT v.id`+issued+` ORDER BY v.rowid DESC LIMIT 1),'')`, ca.ID).Scan(&newest)
	return digest([]byte(store.JSONString([]string{newest, ca.Environment, ca.IssuerRootsPEM}))), err
}

func requestsPoints(req *x509.CertificateRequest) bool {
	for _, e := range req.Extensions {
		if e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 31}) || e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 46}) {
			return true
		}
	}
	return false
}

// An AD CS version stores intermediates only. A root can itself be
// the direct issuer. Never select another chain or the system root pool.
func issuerOf(leafPEM, chainPEM, rootsPEM string, now time.Time) (*x509.Certificate, *x509.Certificate) {
	leaves, err := pki.ParseCertificatesPEM([]byte(leafPEM))
	if err != nil || len(leaves) != 1 || leaves[0].IsCA {
		return nil, nil
	}
	leaf := leaves[0]
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(rootsPEM)) || chainPEM != "" && !inter.AppendCertsFromPEM([]byte(chainPEM)) {
		return nil, nil
	}
	// A saved leaf can expire before its CA. Verify its historical chain,
	// then require a currently valid signing CA for any new publication.
	at := now
	if !at.Before(leaf.NotAfter) {
		at = leaf.NotAfter.Add(-time.Second)
	}
	opts := x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}
	chains, err := leaf.Verify(opts)
	if err != nil || len(chains) == 0 || len(chains[0]) < 2 {
		return nil, nil
	}
	issuer := chains[0][1]
	for _, chain := range chains {
		if len(chain) < 2 || KeyID(chain[1]) != KeyID(issuer) {
			return nil, nil
		}
		if chain[1].NotAfter.After(issuer.NotAfter) {
			issuer = chain[1]
		}
	}
	if !now.Before(issuer.NotAfter) {
		return nil, nil
	}
	if !at.Equal(now) {
		opts.CurrentTime = now
		if _, err := issuer.Verify(opts); err != nil {
			return nil, nil
		}
	}
	return leaf, issuer
}

// Distribution point URIs are sorted. Pick one exact HTTP address per
// publication, and show every other address as unread.
func (s *Source) selectHTTP(addresses []string) string {
	var selected string
	for _, addr := range addresses {
		if selected == "" && usable(addr) {
			selected = addr
		} else {
			s.Unread = append(s.Unread, addr)
		}
	}
	return selected
}

func usable(addr string) bool {
	u, err := url.Parse(addr)
	return err == nil && u.Scheme == "http" && u.Hostname() != "" && u.String() == addr && !strings.Contains(u.Host, "%")
}

// OwnAddress checks an address that an administrator typed. The error says
// what to change.
func OwnAddress(addr string) (string, error) {
	switch {
	case len(addr) > 2048:
		return "", errors.New("Enter at most 2048 characters.")
	case strings.IndexFunc(addr, func(r rune) bool { return r < 33 || r > 126 }) >= 0:
		return "", errors.New("Use only letters, digits and signs without spaces. Write a space as %20.")
	case strings.Contains(addr, "\\"):
		return "", errors.New("Use / instead of \\. A file share cannot be read.")
	}
	u, err := url.Parse(addr)
	if err != nil || !strings.EqualFold(u.Scheme, "http") || u.Hostname() == "" || strings.Contains(u.Host, "%") {
		if err == nil && strings.EqualFold(u.Scheme, "https") {
			return "", errors.New("Use http://. The CA signs the list, so it is published without HTTPS.")
		}
		return "", errors.New("Enter an address that starts with http:// and names a server.")
	}
	if u.User != nil {
		return "", errors.New("Leave out the user name and password.")
	}
	if strings.ContainsAny(addr, "?#") {
		return "", errors.New("Leave out ? and # and what follows.")
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return "", errors.New("Enter a port from 1 to 65535.")
		}
	}
	if strings.Trim(u.Path, "/") == "" {
		return "", errors.New("Add the path of the file after the server name.")
	}
	return u.String(), nil
}
