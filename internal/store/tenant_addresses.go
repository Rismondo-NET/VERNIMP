package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"time"
)

// Kinds of tenant routes that TenantAddresses publishes. Agents and their
// codes are published by workerchan.AgentIndex.
const (
	RouteACMEProfile = "acme_profile"
	RouteIssuingCA   = "issuing_ca"
	RouteMCPToken    = "mcp_token"
	RouteSCEPProfile = "scep_profile"
)

// addressSources reads, for each kind, what the tenant's database offers under
// a public address: the public ID, or for a credential the hex form of its
// stored digest. A new protocol with a public address adds its kind here and
// publishes in the function that creates the object.
//
// A CA stays published for as long as its profile exists: certificates it
// issued name its CRL and certificate addresses, also after a renewal of the
// CA and from the time before a conversion.
var addressSources = map[string]struct {
	query      string
	credential bool
}{
	RouteACMEProfile: {query: `SELECT id FROM acmes_profiles WHERE ?<>0`},
	RouteSCEPProfile: {query: `SELECT id FROM scep_profiles WHERE ?<>0`},
	RouteIssuingCA:   {query: `SELECT ca_profile_id FROM issuing_ca_profiles WHERE ?<>0`},
	RouteMCPToken:    {query: `SELECT lower(hex(token_hash)) FROM mcp_tokens WHERE revoked_ms IS NULL AND (expires_ms IS NULL OR expires_ms>?)`, credential: true},
}

// PublicIDDigest is the route digest of an ID that is public anyway.
func PublicIDDigest(id string) [32]byte { return sha256.Sum256([]byte(id)) }

// TenantAddresses publishes one tenant's public addresses on the platform, so
// that a request without a session finds its tenant. A route is a hint: the
// tenant still authenticates the credential and looks up the object itself.
//
// The two databases commit one after the other. A route is published before
// its object is written, so an object never exists without its address. A stop
// in between leaves a route to nothing, which answers like an unknown address
// and is removed by Repair at the next start. A nil *TenantAddresses is the
// combined installation, which has one database and needs no routes.
type TenantAddresses struct {
	Platform, Cell *DB
	TenantID       string
	Available      func() bool
	Now            func() time.Time
}

// ErrAddress refuses an object whose public address could not be published.
var ErrAddress = errors.New("the public address could not be published; nothing was created")

// Create publishes the address and then runs write, which creates the object
// and commits. After a failed write the address is withdrawn, unless the
// object exists after all.
func (a *TenantAddresses) Create(ctx context.Context, kind string, digest [32]byte, write func() error) error {
	if a == nil {
		return write()
	}
	if _, ok := addressSources[kind]; !ok || !a.Available() {
		return ErrAddress
	}
	if err := a.Platform.Tx(ctx, func(tx *sql.Tx) error { return a.ensure(ctx, tx, kind, digest) }); err != nil {
		return errors.Join(ErrAddress, err)
	}
	err := write()
	if err == nil {
		return nil
	}
	// Even when the request was cancelled. Whatever fails here is repaired at
	// the next start.
	ctx = context.WithoutCancel(ctx)
	if offered, readErr := a.offered(ctx, kind); readErr == nil && !offered[digest] {
		a.Withdraw(ctx, kind, digest)
	}
	return err
}

// PlatformSeq is the platform's newest audit entry, or zero in a combined
// installation.
func (a *TenantAddresses) PlatformSeq(ctx context.Context) (int64, error) {
	if a == nil {
		return 0, nil
	}
	return LastAudit(ctx, a.Platform.SQL())
}

// Withdraw removes an address whose object was removed. A failure leaves a
// route to nothing, which Repair removes.
func (a *TenantAddresses) Withdraw(ctx context.Context, kind string, digest [32]byte) {
	if a != nil {
		_ = DeleteTenantRoute(ctx, a.Platform.SQL(), a.TenantID, kind, digest)
	}
}

// Repair makes the routes equal to what the tenant's database offers. It runs
// before the tenant admits traffic, so nothing is being created. It publishes
// what existed before the installation was converted or the tenant restored.
func (a *TenantAddresses) Repair(ctx context.Context) error {
	want := map[string]map[[32]byte]bool{}
	for kind := range addressSources {
		offered, err := a.offered(ctx, kind)
		if err != nil {
			return err
		}
		want[kind] = offered
	}
	return a.Platform.Tx(ctx, func(tx *sql.Tx) error {
		current, err := ListTenantRoutes(ctx, tx, a.TenantID)
		if err != nil {
			return err
		}
		for _, old := range current {
			offered, mine := want[old.Kind]
			if !mine {
				continue
			}
			if offered[old.Digest] {
				delete(offered, old.Digest)
			} else if err := DeleteTenantRoute(ctx, tx, a.TenantID, old.Kind, old.Digest); err != nil {
				return err
			}
		}
		for _, kind := range slices.Sorted(maps.Keys(want)) {
			for digest := range want[kind] {
				if err := a.ensure(ctx, tx, kind, digest); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// ensure never moves an address that another tenant holds.
func (a *TenantAddresses) ensure(ctx context.Context, tx *sql.Tx, kind string, digest [32]byte) error {
	return CreateTenantRoute(ctx, tx, TenantRoute{Kind: kind, TenantID: a.TenantID, Digest: digest, Created: a.Now()})
}

func (a *TenantAddresses) offered(ctx context.Context, kind string) (map[[32]byte]bool, error) {
	source := addressSources[kind]
	rows, err := a.Cell.SQL().QueryContext(ctx, source.query, max(1, Ms(a.Now())))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[[32]byte]bool{}
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			return nil, err
		}
		digest := PublicIDDigest(value)
		if source.credential {
			if n, err := hex.Decode(digest[:], []byte(value)); err != nil || n != len(digest) {
				return nil, ErrConflict
			}
		}
		out[digest] = true
	}
	return out, rows.Err()
}
