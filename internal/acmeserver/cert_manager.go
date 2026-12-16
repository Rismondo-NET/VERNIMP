package acmeserver

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// CertManagerInput describes one first registration. Only Secret references
// cross the API. Directory trust is independent of the leaf signing hierarchy.
type CertManagerInput struct {
	Namespace      string `json:"namespace"`
	Name           string `json:"name"`
	DNSName        string `json:"dnsName"`
	KeyType        string `json:"keyType"`
	AccountSecret  string `json:"accountSecret"`
	EABID          string `json:"eabId"`
	EABSecret      string `json:"eabSecret"`
	TLSSecret      string `json:"tlsSecret"`
	SystemTrust    bool   `json:"systemTrust"`
	DirectoryCAPEM string `json:"directoryCaPem"`
	Ingress        *struct {
		Class     string   `json:"class"`
		Addresses []string `json:"addresses"`
	} `json:"ingress"`
	RFC2136 *struct {
		ServerIP string `json:"serverIp"`
		KeyName  string `json:"keyName"`
		Secret   string `json:"secret"`
	} `json:"rfc2136"`
}

type CertManagerPreview struct {
	Issuer      map[string]any `json:"issuer"`
	Certificate map[string]any `json:"certificate"`
}

// PreviewCertManager checks a single database snapshot without reserving the
// EAB, reading key material, resolving names or invoking a challenge solver.
func (s *Server) PreviewCertManager(ctx context.Context, profile string, in CertManagerInput) (CertManagerPreview, error) {
	var out CertManagerPreview
	tx, err := s.db().BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	p, err := s.getProfile(ctx, tx, profile)
	if err != nil {
		return out, err
	}
	if !p.supportsCertManagerPreview() {
		return out, input("choose an active lab or staging profile with an HTTPS directory")
	}
	if err := s.checkEnvironment(ctx, tx, p); err != nil {
		return out, err
	}
	if s.opts.Validate == nil || (s.opts.ValidationConfigured != nil && !s.opts.ValidationConfigured()) {
		return out, input("configure ACME validation resolvers first")
	}
	var available bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM acmes_eab e
        WHERE e.profile_id=? AND e.id=? AND e.revoked_ms IS NULL
        AND NOT EXISTS(SELECT 1 FROM acmes_accounts a WHERE a.eab_id=e.id))`, p.ID, in.EABID).Scan(&available)
	if err != nil {
		return out, err
	}
	if !available {
		return out, input("choose an unused, unrevoked EAB ID from this profile")
	}
	policy, err := s.ca.LeafPolicy(ctx, tx, p.CAID)
	if err != nil {
		return out, err
	}
	if policy.EKUTemplate != "tls_server" && policy.EKUTemplate != "tls_both" {
		return out, input("choose an issuing CA that allows TLS server authentication")
	}
	id := identifier{"dns", in.DNSName}
	if !namepolicy.ASCII(in.DNSName) || strings.ToLower(in.DNSName) != in.DNSName || !p.allows(id) {
		return out, input("choose one lower-case DNS name allowed by this profile")
	}
	end := s.now().Add(time.Duration(p.ValidityDays) * 24 * time.Hour)
	leaf := issuingca.CSRLeaf{DNSNames: []string{in.DNSName}, ValidityDays: p.ValidityDays, NotAfter: &end}
	if err := s.ca.CheckCSRLeaf(ctx, tx, p.CAID, leaf); err != nil {
		if errors.Is(err, issuingca.ErrCSRPolicy) {
			return out, input("check the DNS name, CA policy and remaining lifetime of the issuing chain")
		}
		return out, err
	}
	return in.render(p, id, s.now())
}

func (p Profile) supportsCertManagerPreview() bool {
	return p.Directory != "" && !p.ActivationPending && (p.Environment == store.EnvLab || p.Environment == store.EnvStaging)
}

func (in CertManagerInput) render(p Profile, id identifier, now time.Time) (CertManagerPreview, error) {
	var out CertManagerPreview
	if !labelPattern.MatchString(in.Namespace) || !labelPattern.MatchString(in.Name) {
		return out, input("use a lower-case DNS label for the namespace and resource name")
	}
	secrets := []string{in.AccountSecret, in.EABSecret, in.TLSSecret}
	if in.RFC2136 != nil {
		secrets = append(secrets, in.RFC2136.Secret)
	}
	for i, name := range secrets {
		if !labelPattern.MatchString(name) || slices.Contains(secrets[:i], name) {
			return out, input("choose distinct Secret names, each a lower-case DNS label")
		}
	}
	keys := map[string]struct {
		algorithm string
		size      int
	}{
		"ecdsa-p256": {"ECDSA", 256},
		"ecdsa-p384": {"ECDSA", 384},
		"rsa-3072":   {"RSA", 3072},
		"rsa-4096":   {"RSA", 4096},
	}
	key, ok := keys[in.KeyType]
	if !ok || !slices.Contains(p.KeyTypes, in.KeyType) {
		return out, input("choose a supported leaf key type enabled on the profile")
	}
	solver, err := in.solver(p, id)
	if err != nil {
		return out, err
	}
	acme := map[string]any{
		"server":                      p.Directory,
		"disableAccountKeyGeneration": true,
		"privateKeySecretRef":         map[string]string{"name": in.AccountSecret, "key": "tls.key"},
		"externalAccountBinding": map[string]any{
			"keyID":        in.EABID,
			"keySecretRef": map[string]string{"name": in.EABSecret, "key": "hmac"},
		},
		"solvers": []map[string]any{solver},
	}
	if in.SystemTrust == (in.DirectoryCAPEM != "") {
		return out, input("confirm controller system trust or supply one public directory CA certificate")
	}
	if !in.SystemTrust {
		if len(in.DirectoryCAPEM) > 32<<10 {
			return out, input("the directory CA certificate must fit in 32 KiB of PEM")
		}
		certs, err := pki.ParseCertificatesPEM([]byte(in.DirectoryCAPEM))
		if err != nil || len(certs) != 1 || !certs[0].IsCA || now.Before(certs[0].NotBefore) || !now.Before(certs[0].NotAfter) {
			return out, input("provide one currently valid public CA certificate in PEM format")
		}
		pem := pki.EncodeCertificatesPEM(certs[0])
		if strings.TrimSpace(strings.ReplaceAll(in.DirectoryCAPEM, "\r\n", "\n")) != strings.TrimSpace(string(pem)) {
			return out, input("use canonical certificate PEM without headers or additional data")
		}
		acme["caBundle"] = base64.StdEncoding.EncodeToString(pem)
	}
	resource := func(kind string, spec map[string]any) map[string]any {
		return map[string]any{"apiVersion": "cert-manager.io/v1", "kind": kind,
			"metadata": map[string]string{"namespace": in.Namespace, "name": in.Name}, "spec": spec}
	}
	out.Issuer = resource("Issuer", map[string]any{"acme": acme})
	out.Certificate = resource("Certificate", map[string]any{
		"issuerRef":  map[string]string{"name": in.Name, "kind": "Issuer", "group": "cert-manager.io"},
		"dnsNames":   []string{in.DNSName},
		"secretName": in.TLSSecret,
		"duration":   fmt.Sprintf("%dh", 24*p.ValidityDays),
		"privateKey": map[string]any{"algorithm": key.algorithm, "size": key.size, "rotationPolicy": "Always"},
		"usages":     []string{"digital signature", "server auth"},
		// The issuer derives usages from its own policy and rejects critical CSR usage extensions.
		"encodeUsagesInRequest": false,
	})
	return out, nil
}

func (in CertManagerInput) solver(p Profile, id identifier) (map[string]any, error) {
	if (in.Ingress == nil) == (in.RFC2136 == nil) {
		return nil, input("choose exactly one HTTP-01 ingress or DNS-01 RFC 2136 solver")
	}
	offered := offeredChallenges(p, id)
	if ingress := in.Ingress; ingress != nil {
		if !slices.Contains(offered, http01) || !labelPattern.MatchString(ingress.Class) || len(ingress.Addresses) == 0 || len(ingress.Addresses) > 100 {
			return nil, input("HTTP-01 requires an eligible name, ingress class and 1 to 100 ingress addresses")
		}
		list, err := netguard.ParseAddressList(p.ValidationNetworks)
		if err != nil {
			return nil, input("check the validation networks on the profile")
		}
		policy := netguard.ACMEValidationPolicy(list)
		for _, raw := range ingress.Addresses {
			addr, err := netip.ParseAddr(raw)
			if err != nil || policy.Check(id.Value, addr) != nil {
				return nil, input("all ingress addresses must be private and allowed for validation")
			}
		}
		return map[string]any{"http01": map[string]any{"ingress": map[string]string{"ingressClassName": ingress.Class}}}, nil
	}
	if len("_acme-challenge."+strings.TrimPrefix(id.Value, "*.")) > 253 {
		return nil, input("the DNS-01 challenge record would exceed the DNS name length limit")
	}
	dns := in.RFC2136
	ip, err := netip.ParseAddr(dns.ServerIP)
	_, privateErr := netguard.ParsePrivateAddresses([]string{dns.ServerIP})
	if !slices.Contains(offered, dns01) || err != nil || privateErr != nil || !namepolicy.ValidDNSName(dns.KeyName) {
		return nil, input("DNS-01 requires profile support, a private update server IP and a DNS name for the TSIG key")
	}
	return map[string]any{"dns01": map[string]any{"rfc2136": map[string]any{
		"nameserver": netip.AddrPortFrom(ip, 53).String(), "tsigKeyName": dns.KeyName, "tsigAlgorithm": "HMACSHA256",
		"tsigSecretSecretRef": map[string]string{"name": dns.Secret, "key": "tsig"},
	}}}, nil
}
