package internalca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Every tenant has its own root for its agents. Nothing of it is stored: key,
// name and certificate follow from the key of the installation's CA and the
// tenant's entry in the registry. So every backup that holds both can answer
// that tenant's agents, however old it is.
//
// Changing anything that enters the derivation locks out every agent that
// changed to its tenant's root. The fixed vectors in agentroot_test.go exist
// to stop that. If the installation's CA is ever replaced, the key of the first
// one has to stay as the seed.
const (
	agentRootLabel  = "vernimp agent root v1"
	agentRootDomain = ".agents.vernimp.invalid"
	// agentRootGeneration is part of the derivation so that a later release can
	// give the tenants other roots. There is only this one.
	agentRootGeneration = 1
	// AgentRootYears is longer than anything here is meant to run without a new
	// installation: only this server and its agents see the root, and a new one
	// would have to reach every host before the end of this one.
	AgentRootYears = 30
	// maxDerivations is out of reach: one try in 2^32 gives no P-256 key.
	maxDerivations = 100
)

var agentRootName = regexp.MustCompile(`^a[0-9a-f]{32}\.agents\.vernimp\.invalid$`)

// AgentRootName is the server name with which an agent that trusts this root
// has to ask for it, or "" when the root is not that of a tenant.
func AgentRootName(root *x509.Certificate) string {
	if root.IsCA && agentRootName.MatchString(root.Subject.CommonName) {
		return root.Subject.CommonName
	}
	return ""
}

// ErrNoAgentRoot is returned for a tenant that has no agent root: a deleted
// one, or no tenant at all.
var ErrNoAgentRoot = errors.New("internalca: this tenant has no agent root")

// AgentRoot is the certificate authority of one tenant's agents. Its key exists
// only in memory.
type AgentRoot struct {
	*CA
	// Name is the server name that asks for this root. It is also the common
	// name of the certificate and the only name the root can sign for.
	Name string
}

// AgentRoot derives the agent root of a tenant, valid for AgentRootYears from the
// tenant's creation. An agent that holds a copy with other dates accepts it all
// the same, because key and name decide. The first tenant is derived by
// its position and not by its ID: there is always exactly one and it cannot be
// deleted, and an installation that is put back to before its conversion and
// converted again finds the same root.
func (c *CA) AgentRoot(tenant store.Tenant) (*AgentRoot, error) {
	return c.agentRoot(tenant, agentRootGeneration)
}

func (c *CA) agentRoot(tenant store.Tenant, generation int) (*AgentRoot, error) {
	if tenant.State == "deleted" || tenant.Created.IsZero() || (!tenant.Default && (tenant.ID == "" || strings.ContainsRune(tenant.ID, 0))) {
		return nil, ErrNoAgentRoot
	}
	owner := "first"
	if !tenant.Default {
		owner = "tenant:" + tenant.ID
	}
	seed, err := c.key.Bytes()
	if err != nil {
		return nil, fmt.Errorf("internalca: read the seed: %w", err)
	}
	defer clear(seed)
	key, err := deriveAgentKey(seed, owner, generation, ecdsa.ParseRawPrivateKey)
	if err != nil {
		return nil, err
	}
	raw, err := deriveAgent(seed, "name", owner, generation, 0, 16)
	if err != nil {
		return nil, err
	}
	// The letter keeps the label from looking like a number.
	name := "a" + hex.EncodeToString(raw) + agentRootDomain
	cert, err := agentRootCertificate(key, name, tenant.Created)
	if err != nil {
		return nil, err
	}
	return &AgentRoot{CA: &CA{cert: cert, key: key}, Name: name}, nil
}

// deriveAgent separates its inputs with a zero byte, which none of them holds.
func deriveAgent(seed []byte, purpose, owner string, generation, counter, size int) ([]byte, error) {
	info := strings.Join([]string{agentRootLabel, purpose, owner, strconv.Itoa(generation), strconv.Itoa(counter)}, "\x00")
	return hkdf.Key(sha256.New, seed, nil, info, size)
}

// deriveAgentKey takes the first derived value that is a P-256 key. The parser
// refuses zero and everything from the order of the curve on, so no value is
// reduced and none is more likely than another.
func deriveAgentKey(seed []byte, owner string, generation int, parse func(elliptic.Curve, []byte) (*ecdsa.PrivateKey, error)) (*ecdsa.PrivateKey, error) {
	for counter := range maxDerivations {
		raw, err := deriveAgent(seed, "key", owner, generation, counter, 32)
		if err != nil {
			return nil, fmt.Errorf("internalca: derive an agent root: %w", err)
		}
		key, err := parse(elliptic.P256(), raw)
		clear(raw)
		if err == nil {
			return key, nil
		}
	}
	return nil, errors.New("internalca: no agent root key could be derived")
}

func agentRootCertificate(key *ecdsa.PrivateKey, name string, created time.Time) (*x509.Certificate, error) {
	created = created.UTC()
	// Set here and not by the library, whose own choice changed once already.
	id, err := pki.SubjectKeyID(key.Public())
	if err != nil {
		return nil, err
	}
	var noAddress []*net.IPNet
	for _, all := range []string{"0.0.0.0/0", "::/0"} {
		_, n, err := net.ParseCIDR(all)
		if err != nil {
			return nil, err
		}
		noAddress = append(noAddress, n)
	}
	tpl := &x509.Certificate{
		SerialNumber:                big.NewInt(1),
		Subject:                     pkix.Name{CommonName: name},
		SubjectKeyId:                id,
		NotBefore:                   created.Add(-backdate),
		NotAfter:                    created.AddDate(AgentRootYears, 0, 0),
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{name},
		ExcludedIPRanges:            noAddress,
		ExtKeyUsage:                 []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IsCA:                        true,
		BasicConstraintsValid:       true,
		MaxPathLenZero:              true,
		KeyUsage:                    x509.KeyUsageCertSign,
	}
	// Without a source of random numbers the signature is the deterministic
	// one of RFC 6979, so the whole certificate is the same every time.
	der, err := x509.CreateCertificate(nil, tpl, tpl, key.Public(), key)
	if err != nil {
		return nil, fmt.Errorf("internalca: create an agent root: %w", err)
	}
	return x509.ParseCertificate(der)
}
