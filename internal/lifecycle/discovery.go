package lifecycle

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/discovery"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsplan"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func discoveryInputError(err error) error {
	if errors.Is(err, discovery.ErrInvalid) {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return err
}

type DiscoveryDraftInput struct {
	ConsumerID string            `json:"consumerId"`
	Kind       string            `json:"kind"`
	Params     map[string]string `json:"params"`
}

type DiscoveryClaimInput struct {
	Name          string               `json:"name"`
	CAProfileID   string               `json:"caProfileId"`
	Environment   string               `json:"environment"`
	KeyPolicy     string               `json:"keyPolicy"`
	DNSProfileIDs []string             `json:"dnsProfileIds"`
	Draft         *DiscoveryDraftInput `json:"draft"`
}

func discoveryRefusal(code string) error {
	why := cause.Cause{Code: code}
	return cause.With(invalid("%s", cause.Sentence(why, false)), code, nil)
}

func (s *Service) doClaimDiscovery(ctx context.Context, actor, id string, in DiscoveryClaimInput) (discovery.Claim, error) {
	db := s.DB.SQL()
	x, err := discovery.GetSighting(ctx, db, id)
	if err != nil {
		return discovery.Claim{}, err
	}
	if err := checkName(in.Name); err != nil {
		return discovery.Claim{}, err
	}
	if in.Environment == "" {
		in.Environment = store.EnvStaging
	}
	if err := checkEnvironment(in.Environment); err != nil {
		return discovery.Claim{}, err
	}
	ca, err := store.GetCAProfile(ctx, db, in.CAProfileID)
	if errors.Is(err, store.ErrNotFound) {
		return discovery.Claim{}, invalid("unknown CA profile")
	}
	if err != nil {
		return discovery.Claim{}, err
	}
	if in.KeyPolicy == "" {
		in.KeyPolicy = string(pki.RSA3072)
	}
	if !pki.KeyPolicy(in.KeyPolicy).Valid() {
		return discovery.Claim{}, invalid("keyPolicy must be rsa-3072 or ecdsa-p256")
	}
	if _, err := certificateNames(x.Names); err != nil {
		return discovery.Claim{}, discoveryRefusal(cause.DiscoveryClaimNames)
	}
	c, err := s.DNSDraft(x.Names, in.DNSProfileIDs, ca.ID, false)
	if err != nil {
		return discovery.Claim{}, err
	}
	plannedZones := make(map[string][]string)
	for _, id := range c.DNSProfileIDs {
		profile, err := store.GetDNSProfile(ctx, db, id)
		if errors.Is(err, store.ErrNotFound) {
			return discovery.Claim{}, invalid("unknown DNS profile %q", id)
		} else if err != nil {
			return discovery.Claim{}, err
		}
		plannedZones[id] = profile.Zones
	}
	c.ID, c.Name, c.Environment = store.NewID("crt"), in.Name, in.Environment
	c.KeyPolicy, c.Created = in.KeyPolicy, s.Clock.Now()
	plan, _, err := s.PlanDNS(ctx, c)
	if err != nil {
		var refusal *dnsplan.Error
		if errors.As(err, &refusal) {
			return discovery.Claim{}, invalid("%s", refusal.Msg)
		}
		return discovery.Claim{}, err
	}
	claim := discovery.Claim{SightingID: id, CertificateID: c.ID, ClaimedAt: c.Created}
	err = s.created(ctx, actor, "certificate", c.ID, map[string]any{
		"name": c.Name, "names": c.Names, "environment": c.Environment, "dns_profiles": c.DNSProfileIDs, "dns_plan": planDetail(plan), "sighting": id,
	}, func(tx *sql.Tx) error {
		if err := checkPlannedZones(ctx, tx, plannedZones); err != nil {
			return err
		}
		match, err := discovery.MatchSighting(ctx, tx, x)
		if err != nil {
			return err
		}
		if match.Status != "unmanaged" {
			return conflictf("this sighting already has a managed certificate or candidate")
		}
		if in.Draft != nil {
			claim.Draft, err = s.discoveryDraft(ctx, tx, x, *in.Draft)
			if err != nil {
				return err
			}
		}
		if err := store.CreateCertificate(ctx, tx, c); err != nil {
			return err
		}
		return discovery.SaveClaim(ctx, tx, claim)
	})
	return claim, err
}

func (s *Service) discoveryDraft(ctx context.Context, q store.Querier, x discovery.Sighting, in DiscoveryDraftInput) (*discovery.Draft, error) {
	if x.Host == "" || x.Port == 0 {
		return nil, invalid("this source did not observe a serving endpoint")
	}
	out := &discovery.Draft{Mode: "monitor_only", Host: x.Host, Port: x.Port, Protocol: x.Protocol}
	if in.ConsumerID == "" {
		if in.Kind != "" || len(in.Params) != 0 {
			return nil, invalid("a binding kind or parameters need a consumer")
		}
		return out, nil
	}
	consumer, err := store.GetConsumer(ctx, q, in.ConsumerID)
	if err != nil {
		return nil, err
	}
	adapter, err := s.Adapters.Get(consumer.Adapter)
	if err != nil {
		return nil, err
	}
	kind, ok := adapter.Manifest().BindingKind(in.Kind)
	if !ok {
		return nil, invalid("choose a binding kind of the selected consumer")
	}
	if err := adapter.CheckBinding(adapters.Binding{Kind: kind.Kind, Params: in.Params}); err != nil {
		return nil, invalid("%v", err)
	}
	conn, err := store.GetConnectionProfile(ctx, q, consumer.ConnectionProfileID)
	if err != nil {
		return nil, err
	}
	onEndpoint := conn.Host == x.Host && conn.Port == x.Port
	if !onEndpoint {
		bindings, err := store.ListConsumerBindings(ctx, q, consumer.ID)
		if err != nil {
			return nil, err
		}
		for _, b := range bindings {
			onEndpoint = onEndpoint || slices.ContainsFunc(b.Endpoints, func(ep store.Endpoint) bool {
				return ep.Host == x.Host && ep.Port == x.Port && (ep.SNI == "" || ep.SNI == x.Host)
			})
		}
	}
	if !onEndpoint {
		return nil, invalid("the selected consumer has no configured connection or binding at this endpoint")
	}
	out.Mode, out.ConsumerID, out.Kind, out.Params = "adapter", consumer.ID, kind.Kind, in.Params
	return out, nil
}

type DiscoveryImportInput struct {
	CertificateID                   string
	PFX, Password, KeyPEM, ChainPEM vault.Secret
}

type ImportedVersion struct {
	ID            string    `json:"id"`
	CertificateID string    `json:"certificateId"`
	VersionNumber int       `json:"versionNumber"`
	Fingerprint   string    `json:"fingerprint"`
	NotAfter      time.Time `json:"notAfter"`
	Restriction   string    `json:"restriction,omitempty"`
}

func importRestriction(policy pki.KeyPolicy, key crypto.PublicKey, expired bool) string {
	if expired {
		return store.DiscoveryImportExpired
	}
	switch public := key.(type) {
	case *rsa.PublicKey:
		bits := public.N.BitLen()
		if (policy == pki.RSA3072 && bits >= 3072) || (policy == pki.RSA4096 && bits >= 4096) {
			return ""
		}
	case *ecdsa.PublicKey:
		if (policy == pki.ECDSAP256 && public.Curve == elliptic.P256()) ||
			(policy == pki.ECDSAP384 && public.Curve == elliptic.P384()) {
			return ""
		}
	}
	return store.DiscoveryImportBelowPolicy
}

func importExistingScope(c store.Certificate) approval.Scope {
	return approval.Scope{Action: approval.ActionImportExisting, Certificate: c.ID, CAProfile: c.CAProfileID}
}

const discoveryUploadLimit = 512 << 10

func parseDiscoveryImport(in DiscoveryImportInput) (crypto.Signer, pki.Bundle, error) {
	var key crypto.Signer
	var b pki.Bundle
	var err error
	if !in.PFX.IsZero() {
		if !in.KeyPEM.IsZero() || !in.ChainPEM.IsZero() {
			return nil, b, discoveryRefusal(cause.DiscoveryImportInvalid)
		}
		if in.PFX.Len() > base64.StdEncoding.EncodedLen(discoveryUploadLimit) || in.Password.Len() > 1024 {
			return nil, b, discoveryRefusal(cause.DiscoveryUploadTooLarge)
		}
		raw := make([]byte, base64.StdEncoding.DecodedLen(in.PFX.Len()))
		defer clear(raw)
		n, err := base64.StdEncoding.Decode(raw, in.PFX.Reveal())
		if err != nil {
			return nil, b, discoveryRefusal(cause.DiscoveryImportInvalid)
		}
		if n > discoveryUploadLimit {
			return nil, b, discoveryRefusal(cause.DiscoveryUploadTooLarge)
		}
		key, b, err = pki.DecodePFX(raw[:n], in.Password)
		if errors.Is(err, pki.ErrPFXPassword) {
			return nil, b, discoveryRefusal(cause.DiscoveryPFXPassword)
		}
		if err != nil {
			return nil, b, discoveryRefusal(cause.DiscoveryImportInvalid)
		}
	} else {
		if in.KeyPEM.Len()+in.ChainPEM.Len() > discoveryUploadLimit {
			return nil, b, discoveryRefusal(cause.DiscoveryUploadTooLarge)
		}
		if !in.Password.IsZero() {
			return nil, b, discoveryRefusal(cause.DiscoveryImportInvalid)
		}
		key, err = pki.ReadPEMKey(in.KeyPEM)
		if err != nil {
			return nil, b, discoveryRefusal(cause.DiscoveryImportInvalid)
		}
		b, err = pki.ParseBundle(in.ChainPEM.Reveal())
		if err != nil {
			return nil, b, discoveryRefusal(cause.DiscoveryImportInvalid)
		}
	}
	if b.Leaf == nil || discovery.IsPrecertificate(b.Leaf) || len(b.Chain) > 31 {
		return nil, b, discoveryRefusal(cause.DiscoveryImportInvalid)
	}
	if err := pki.KeyMatchesCertificate(key, b.Leaf); err != nil {
		return nil, b, discoveryRefusal(cause.DiscoveryKeyMismatch)
	}
	return key, b, nil
}

func (s *Service) doImportDiscovery(ctx context.Context, actor, id string, in DiscoveryImportInput) (ImportedVersion, error) {
	var out ImportedVersion
	db := s.DB.SQL()
	c, err := store.GetCertificate(ctx, db, in.CertificateID)
	if err != nil {
		return out, err
	}
	if err := discoveryImportAvailable(ctx, db, c.ID); err != nil {
		return out, err
	}
	if err := s.require(ctx, importExistingScope(c)); err != nil {
		return out, err
	}
	x, err := discovery.GetSighting(ctx, db, id)
	if err != nil {
		return out, err
	}
	key, bundle, err := parseDiscoveryImport(in)
	if err != nil {
		return out, err
	}
	leaf := bundle.Leaf
	fp := pki.Fingerprint(leaf)
	fromPrecert := x.Precertificate && leaf.Issuer.String() == x.Issuer && leaf.SerialNumber.Text(16) == x.Serial &&
		pki.SPKIFingerprint(leaf) == x.SPKIFingerprint
	if (fp != x.Fingerprint && !fromPrecert) || len(leaf.IPAddresses) != 0 || !discovery.SameNames(leaf.DNSNames, c.Names) {
		return out, discoveryRefusal(cause.DiscoveryImportLeaf)
	}
	secret, err := pki.MarshalPKCS8(key)
	if err != nil {
		return out, discoveryRefusal(cause.DiscoveryImportInvalid)
	}
	defer secret.Zero()
	v := store.Version{ID: store.NewID("ver"), CertificateID: c.ID, Fingerprint: fp, NotBefore: leaf.NotBefore,
		NotAfter: leaf.NotAfter, Serial: leaf.SerialNumber.Text(16), Created: s.Clock.Now(),
		LeafPEM: string(pki.EncodeCertificatesPEM(leaf)), ChainPEM: string(pki.EncodeCertificatesPEM(bundle.Chain...))}
	// The vault associates certificate keys with the version's order ID.
	// Imports use a unique local ID in that slot, without fabricating an ACME order.
	v.OrderID = "import:" + v.ID
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		current, err := store.GetCertificate(ctx, tx, c.ID)
		if err != nil {
			return err
		}
		if !discovery.SameNames(leaf.DNSNames, current.Names) {
			return discoveryRefusal(cause.DiscoveryImportLeaf)
		}
		if err := discoveryImportAvailable(ctx, tx, c.ID); err != nil {
			return err
		}
		v.ImportRestriction = importRestriction(pki.KeyPolicy(current.KeyPolicy), leaf.PublicKey, !v.Created.Before(v.NotAfter))
		if v.ImportRestriction != "" && x.Presented > 0 {
			v.ImportBindingID, err = store.DiscoveryBindingAt(ctx, tx, c.ID, x.Host, x.Port)
			if err != nil {
				return err
			}
		}
		if _, err := s.Approvals.Admit(ctx, tx, importExistingScope(current), actor, "version:"+v.ID); err != nil {
			return err
		}
		v.KeySecretID, err = s.Keys.Put(ctx, tx, v.OrderID, keystore.PurposeCertificateKey, secret)
		if err != nil {
			return err
		}
		if err := store.CreateVersion(ctx, tx, v); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO discovery_imports(version_id,sighting_id,imported_ms) VALUES(?,?,?)`,
			v.ID, id, store.Ms(v.Created)); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "version.imported", ObjectType: "certificate", ObjectID: c.ID,
			Detail: map[string]any{"version": v.ID, "sighting": id, "fingerprint": v.Fingerprint,
				"restriction": v.ImportRestriction, "binding": v.ImportBindingID}})
	})
	return ImportedVersion{ID: v.ID, CertificateID: c.ID, VersionNumber: 1, Fingerprint: fp,
		NotAfter: v.NotAfter, Restriction: v.ImportRestriction}, err
}

func discoveryImportAvailable(ctx context.Context, q store.Querier, certificateID string) error {
	if err := requireUnarchived(ctx, q, certificateID); err != nil {
		return err
	}
	var busy bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM versions WHERE certificate_id=?)
		OR EXISTS(SELECT 1 FROM jobs WHERE subject_type='certificate' AND subject_id=? AND kind='issue'
			AND state IN ('queued','running','needs_attention'))`, certificateID, certificateID).Scan(&busy); err != nil {
		return err
	}
	if busy {
		return conflictf("import requires a certificate with no version or pending issuance")
	}
	return nil
}
