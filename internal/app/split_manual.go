package app

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"net"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/discovery"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Upper bounds for what one stored manual request can carry. They match the
// upload limits (32 certificates per bundle) and the existing CSR bound.
const (
	splitManualCSRMax   = 65536
	splitManualChainMax = 31
)

// manualOK authenticates every completed manual upload in the source, as the
// product recorded it, without any network access or reissue. It is not a new
// trust decision and never relaxes the recorded one: each version must still
// be bound to its own signed CSR, its sealed key, its certificate's names,
// subject, key policy and environment, and to a chain that validated at the
// recorded upload time against an anchor explicitly configured for that
// environment. An unknown root is never accepted as production by default.
// Pending requests have no signed evidence and refuse the check.
func (s splitPreviewSource) manualOK(ctx context.Context, tx *sql.Tx) bool {
	if ctx == nil || tx == nil || ctx.Err() != nil {
		return false
	}
	// Nothing requested and nothing signed: there is no manual evidence to
	// authenticate, as before. Any version of a manual certificate counts.
	var present bool
	if tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.manual_certificate_requests)
		OR EXISTS(SELECT 1 FROM main.versions v JOIN main.certificates c ON c.id=v.certificate_id
			LEFT JOIN main.ca_profiles a ON a.id=c.ca_profile_id
			LEFT JOIN main.manual_certificate_profiles p ON p.certificate_id=c.id
			WHERE a.source=? OR p.certificate_id IS NOT NULL)`, store.CASourceManual).Scan(&present) != nil {
		return false
	}
	if !present {
		return true
	}
	if !s.usedLocal || s.keys == nil || s.keys.Vault == nil || !splitVersionNamesSafe(ctx, tx) {
		return false
	}
	anchors, ok := splitManualAnchors(s.anchors)
	if !ok || !splitManualHistory(ctx, tx) {
		return false
	}
	requests, ok := readSplitManualRequests(ctx, tx)
	if !ok {
		return false
	}
	certs := map[string]splitManualCertificate{}
	for _, r := range requests {
		c, seen := certs[r.certificate]
		if !seen {
			if c, ok = readSplitManualCertificate(ctx, tx, r.certificate); !ok {
				return false
			}
			certs[r.certificate] = c
		}
		if !s.manualVersionOK(ctx, tx, anchors, c, r) {
			return false
		}
	}
	return ctx.Err() == nil
}

// splitManualAnchors validates the configured anchors as the server does and
// refuses any fingerprint that is listed for more than one environment.
func splitManualAnchors(a authz.IssuingCAAnchors) (authz.IssuingCAAnchors, bool) {
	if _, err := (authz.Environments{IssuingCAAnchors: a}).Validated(); err != nil {
		return a, false
	}
	seen := map[string]bool{}
	out := authz.IssuingCAAnchors{}
	for _, list := range []struct {
		in  []string
		out *[]string
	}{{a.Lab, &out.Lab}, {a.Staging, &out.Staging}, {a.Production, &out.Production}} {
		unique := map[string]bool{}
		for _, raw := range list.in {
			fp := strings.ToLower(raw)
			if seen[fp] && !unique[fp] {
				return a, false
			}
			if !unique[fp] {
				*list.out = append(*list.out, fp)
			}
			seen[fp], unique[fp] = true, true
		}
	}
	return out, true
}

// splitManualHistory binds the relational history: every manual certificate
// uses the manual CA profile of its own environment, every version of a
// manual certificate is the completion of exactly one of its requests with
// the same key, and no request is pending or points at a foreign version.
const splitManualHistoryQuery = `SELECT
	EXISTS(SELECT 1 FROM main.manual_certificate_requests WHERE version_id IS NULL)
	OR EXISTS(SELECT 1 FROM main.manual_certificate_profiles p LEFT JOIN main.certificates c ON c.id=p.certificate_id
		LEFT JOIN main.ca_profiles a ON a.id=c.ca_profile_id
		WHERE c.id IS NULL OR a.id IS NULL OR a.source IS NOT ?1 OR a.environment IS NOT c.environment
		OR c.ca_profile_id IS NOT 'manual-csr-'||c.environment OR typeof(p.subject)<>'text')
	OR EXISTS(SELECT 1 FROM main.certificates c JOIN main.ca_profiles a ON a.id=c.ca_profile_id
		WHERE a.source=?1 AND NOT EXISTS(SELECT 1 FROM main.manual_certificate_profiles p WHERE p.certificate_id=c.id))
	OR EXISTS(SELECT 1 FROM main.versions v JOIN main.manual_certificate_profiles p ON p.certificate_id=v.certificate_id
		WHERE (SELECT count(*) FROM main.manual_certificate_requests r WHERE r.version_id=v.id)<>1
		OR NOT EXISTS(SELECT 1 FROM main.manual_certificate_requests r WHERE r.version_id=v.id AND r.id=v.order_id
			AND r.certificate_id=v.certificate_id AND r.key_secret_id=v.key_secret_id))
	OR EXISTS(SELECT 1 FROM main.manual_certificate_requests r LEFT JOIN main.versions v ON v.id=r.version_id
		WHERE v.id IS NULL OR v.certificate_id IS NOT r.certificate_id OR v.order_id IS NOT r.id OR v.key_secret_id IS NOT r.key_secret_id)`

func splitManualHistory(ctx context.Context, tx *sql.Tx) bool {
	var broken bool
	return tx.QueryRowContext(ctx, splitManualHistoryQuery, store.CASourceManual).Scan(&broken) == nil && !broken && ctx.Err() == nil
}

type splitManualRequest struct {
	id, certificate, version, keySecret string
	csr                                 []byte
	createdMS                           int64
	trust                               store.ManualVersionTrust
}

// Read the requests completely before opening further statements on the
// transaction. Storage classes are checked so a changed type cannot be masked
// by a scan conversion; a filtered row makes the counts disagree.
func readSplitManualRequests(ctx context.Context, tx *sql.Tx) ([]splitManualRequest, bool) {
	var total int
	if tx.QueryRowContext(ctx, "SELECT count(*) FROM main.manual_certificate_requests").Scan(&total) != nil || total < 1 {
		return nil, false
	}
	rows, err := tx.QueryContext(ctx, `SELECT id,certificate_id,version_id,key_secret_id,csr_der,created_ms,chain_trust,untrusted_acknowledged
		FROM main.manual_certificate_requests
		WHERE typeof(id)='text' AND typeof(certificate_id)='text' AND typeof(version_id)='text' AND typeof(key_secret_id)='text'
		AND typeof(csr_der)='blob' AND length(csr_der) BETWEEN 1 AND ? AND typeof(created_ms)='integer'
		AND typeof(chain_trust)='text' AND typeof(untrusted_acknowledged)='integer'
		ORDER BY certificate_id,created_ms,id`, splitManualCSRMax)
	if err != nil {
		return nil, false
	}
	defer rows.Close()
	var out []splitManualRequest
	for rows.Next() {
		var r splitManualRequest
		if rows.Scan(&r.id, &r.certificate, &r.version, &r.keySecret, &r.csr, &r.createdMS, &r.trust.ChainTrust, &r.trust.UntrustedAcknowledged) != nil ||
			r.id == "" || r.certificate == "" || r.version == "" || r.keySecret == "" {
			return nil, false
		}
		out = append(out, r)
	}
	if rows.Err() != nil || len(out) != total {
		return nil, false
	}
	return out, ctx.Err() == nil
}

type splitManualCertificate struct {
	store.Certificate
	dns     []string
	ips     []net.IP
	subject splitManualSubject
}

// The stored subject as the product writes it. Unknown members are refused.
type splitManualSubject struct {
	CommonName         string `json:"commonName"`
	Organization       string `json:"organization"`
	OrganizationalUnit string `json:"organizationalUnit"`
	Country            string `json:"country"`
	Province           string `json:"province"`
	Locality           string `json:"locality"`
}

func readSplitManualCertificate(ctx context.Context, tx *sql.Tx, id string) (splitManualCertificate, bool) {
	var out splitManualCertificate
	c, err := store.GetCertificate(ctx, tx, id)
	if err != nil || c.ID != id || len(c.Names) == 0 || len(c.Names) > 100 || !pki.KeyPolicy(c.KeyPolicy).Valid() ||
		!slices.Contains([]string{store.EnvLab, store.EnvStaging, store.EnvProduction}, c.Environment) ||
		c.CAProfileID != "manual-csr-"+c.Environment {
		return out, false
	}
	ca, err := store.GetCAProfile(ctx, tx, c.CAProfileID)
	if err != nil || ca.Source != store.CASourceManual || ca.Environment != c.Environment {
		return out, false
	}
	var raw string
	if tx.QueryRowContext(ctx, "SELECT subject FROM main.manual_certificate_profiles WHERE certificate_id=?", id).Scan(&raw) != nil {
		return out, false
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&out.subject) != nil || dec.More() {
		return out, false
	}
	// The CSR carries the names in the stored order, split by type.
	for _, name := range c.Names {
		if ip := net.ParseIP(name); ip != nil {
			out.ips = append(out.ips, ip)
		} else if name != "" {
			out.dns = append(out.dns, name)
		} else {
			return out, false
		}
	}
	out.Certificate = c
	return out, ctx.Err() == nil
}

func (s splitPreviewSource) manualVersionOK(ctx context.Context, tx *sql.Tx, anchors authz.IssuingCAAnchors, c splitManualCertificate, r splitManualRequest) bool {
	key, ok := checkSplitManualCSR(c, r.csr)
	if !ok {
		return false
	}
	v, err := store.GetVersion(ctx, tx, r.version)
	if err != nil || v.ID != r.version || v.CertificateID != c.ID || v.OrderID != r.id || v.KeySecretID != r.keySecret ||
		v.Created.IsZero() || store.Ms(v.Created) < r.createdMS || !checkSplitLeaf(ctx, tx, s.keys.Vault, v) {
		return false
	}
	leaves, err := pki.ParseCertificatesPEM([]byte(v.LeafPEM))
	if err != nil || len(leaves) != 1 {
		return false
	}
	leaf := leaves[0]
	names := slices.Clone(leaf.DNSNames)
	for _, ip := range leaf.IPAddresses {
		names = append(names, ip.String())
	}
	if leaf.IsCA || discovery.IsPrecertificate(leaf) || pki.PublicKeyMatchesCertificate(key, leaf) != nil ||
		!discovery.SameNames(names, c.Names) || len(leaf.EmailAddresses)+len(leaf.URIs) != 0 ||
		v.Created.Before(leaf.NotBefore) || !v.Created.Before(leaf.NotAfter) {
		return false
	}
	chain, ok := splitManualChain(leaf, v.ChainPEM)
	if !ok {
		return false
	}
	env := authz.Environments{IssuingCAAnchors: anchors}
	if c.Environment == store.EnvProduction {
		return splitManualProduction(ctx, tx, env, c, r.trust, v, leaf, chain)
	}
	return splitManualNonproduction(ctx, tx, env, c, r.trust, v, leaf, chain)
}

// checkSplitManualCSR returns the CSR key only for a request that the product
// would have generated for this certificate: its signature, key policy,
// subject, names and extensions all match the stored definition.
//
// pki.CSRPublicKey is not used: it validates portal CSRs and refuses the
// profile subject attributes and IP names that pki.NewManualCSR writes.
func checkSplitManualCSR(c splitManualCertificate, der []byte) (crypto.PublicKey, bool) {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil || !bytes.Equal(csr.Raw, der) || csr.CheckSignature() != nil ||
		!slices.Contains([]x509.SignatureAlgorithm{x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
			x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512}, csr.SignatureAlgorithm) ||
		splitManualKeyPolicy(csr.PublicKey) != pki.KeyPolicy(c.KeyPolicy) {
		return nil, false
	}
	key := csr.PublicKey
	if !slices.Equal(csr.DNSNames, c.dns) || len(csr.IPAddresses) != len(c.ips) ||
		len(csr.EmailAddresses)+len(csr.URIs) != 0 {
		return nil, false
	}
	for i, ip := range csr.IPAddresses {
		if !ip.Equal(c.ips[i]) {
			return nil, false
		}
	}
	for _, ext := range csr.Extensions {
		if !ext.Id.Equal([]int{2, 5, 29, 17}) {
			return nil, false
		}
	}
	want := c.subject
	if want.CommonName == "" {
		want.CommonName = c.Names[0]
	}
	got := csr.Subject
	single := func(values []string, value string) bool {
		if value == "" {
			return len(values) == 0
		}
		return len(values) == 1 && values[0] == value
	}
	count := 1
	for _, v := range []string{want.Organization, want.OrganizationalUnit, want.Country, want.Province, want.Locality} {
		if v != "" {
			count++
		}
	}
	if got.CommonName != want.CommonName || !single(got.Organization, want.Organization) ||
		!single(got.OrganizationalUnit, want.OrganizationalUnit) || !single(got.Country, want.Country) ||
		!single(got.Province, want.Province) || !single(got.Locality, want.Locality) ||
		len(got.StreetAddress)+len(got.PostalCode) != 0 || got.SerialNumber != "" || len(got.Names) != count {
		return nil, false
	}
	return key, true
}

// splitManualChain returns the stored issuer chain in signing order. As at
// upload, each certificate must sign the previous one and every stored
// certificate must be on that single path.
func splitManualChain(leaf *x509.Certificate, chainPEM string) ([]*x509.Certificate, bool) {
	if chainPEM == "" {
		return nil, false
	}
	chain, err := pki.ParseCertificatesPEM([]byte(chainPEM))
	if err != nil || len(chain) == 0 || len(chain) > splitManualChainMax {
		return nil, false
	}
	child := leaf
	seen := [][]byte{leaf.Raw}
	for _, cert := range chain {
		if !cert.IsCA || !cert.BasicConstraintsValid || discovery.IsPrecertificate(cert) ||
			!bytes.Equal(child.RawIssuer, cert.RawSubject) || child.CheckSignatureFrom(cert) != nil ||
			slices.ContainsFunc(seen, func(raw []byte) bool { return bytes.Equal(raw, cert.Raw) }) {
			return nil, false
		}
		seen = append(seen, cert.Raw)
		child = cert
	}
	return chain, true
}

func splitManualVerify(leaf *x509.Certificate, anchor *x509.Certificate, below []*x509.Certificate, v store.Version) bool {
	roots := x509.NewCertPool()
	roots.AddCert(anchor)
	intermediates := x509.NewCertPool()
	for _, cert := range below {
		intermediates.AddCert(cert)
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: v.Created,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return err == nil
}

func splitManualClass(ctx context.Context, tx *sql.Tx, env authz.Environments, cert *x509.Certificate) (string, bool) {
	class, err := env.IssuingCAEnvironment(ctx, tx, string(pki.EncodeCertificatesPEM(cert)))
	return class, err == nil
}

// Lab and staging: the recorded environment trust, a self-signed root that an
// explicit anchor of the certificate's own environment names, and no chain
// certificate that an anchor assigns to any other environment.
func splitManualNonproduction(ctx context.Context, tx *sql.Tx, env authz.Environments, c splitManualCertificate,
	trust store.ManualVersionTrust, v store.Version, leaf *x509.Certificate, chain []*x509.Certificate) bool {
	if trust != (store.ManualVersionTrust{ChainTrust: store.ManualTrustEnvironment}) {
		return false
	}
	root := chain[len(chain)-1]
	if !bytes.Equal(root.RawIssuer, root.RawSubject) || root.CheckSignatureFrom(root) != nil {
		return false
	}
	production := splitAnchorSet(env.IssuingCAAnchors.Production)
	for i, cert := range chain {
		class, ok := splitManualClass(ctx, tx, env, cert)
		if !ok || production[pki.SPKIFingerprint(cert)] {
			return false
		}
		if i == len(chain)-1 && class != c.Environment {
			return false
		}
		// An intermediate is either unlisted (classified production by
		// default) or listed for this same environment.
		if class != c.Environment && class != store.EnvProduction {
			return false
		}
	}
	return splitManualVerify(leaf, root, chain[:len(chain)-1], v) && ctx.Err() == nil
}

// Production: only an anchor explicitly listed for production counts. The
// default production classification of unknown roots is never sufficient.
// The anchor may be the root or an intermediate of the stored chain; the leaf
// must validate up to it at the recorded upload time. The recorded trust is
// kept as written and must be one the upload could have produced.
func splitManualProduction(ctx context.Context, tx *sql.Tx, env authz.Environments, c splitManualCertificate,
	trust store.ManualVersionTrust, v store.Version, leaf *x509.Certificate, chain []*x509.Certificate) bool {
	switch trust {
	case store.ManualVersionTrust{ChainTrust: store.ManualTrustSystem},
		store.ManualVersionTrust{ChainTrust: store.ManualTrustUntrusted, UntrustedAcknowledged: true},
		store.ManualVersionTrust{ChainTrust: store.ManualTrustRootsUnavailable, UntrustedAcknowledged: true}:
	default:
		return false
	}
	production := splitAnchorSet(env.IssuingCAAnchors.Production)
	if len(production) == 0 || !splitManualProductionLeaf(leaf, c.Names) {
		return false
	}
	for _, cert := range chain {
		if class, ok := splitManualClass(ctx, tx, env, cert); !ok || class != store.EnvProduction {
			return false
		}
	}
	for i := len(chain) - 1; i >= 0; i-- {
		if production[pki.SPKIFingerprint(chain[i])] && splitManualVerify(leaf, chain[i], chain[:i], v) {
			return ctx.Err() == nil
		}
	}
	return false
}

// The same leaf rules the upload applies to production certificates.
func splitManualProductionLeaf(leaf *x509.Certificate, names []string) bool {
	for _, attribute := range leaf.Subject.Names {
		if !attribute.Type.Equal([]int{2, 5, 4, 3}) {
			continue
		}
		cn, _ := attribute.Value.(string)
		if cn == "" || !slices.ContainsFunc(names, func(name string) bool { return discovery.SameNames([]string{cn}, []string{name}) }) {
			return false
		}
	}
	usage := x509.KeyUsageDigitalSignature
	if leaf.PublicKeyAlgorithm == x509.RSA {
		usage |= x509.KeyUsageKeyEncipherment
	}
	return leaf.KeyUsage == 0 || leaf.KeyUsage&usage != 0
}

// splitManualKeyPolicy names the standard leaf policy of a public key.
func splitManualKeyPolicy(key crypto.PublicKey) pki.KeyPolicy {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		if k.Curve == elliptic.P256() {
			return pki.ECDSAP256
		}
	case *rsa.PublicKey:
		if k.E == 65537 && k.N.BitLen() == 3072 {
			return pki.RSA3072
		}
	}
	return ""
}

func splitAnchorSet(list []string) map[string]bool {
	out := make(map[string]bool, len(list))
	for _, fp := range list {
		out[strings.ToLower(fp)] = true
	}
	return out
}
