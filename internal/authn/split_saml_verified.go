package authn

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"os"
	"reflect"
	"slices"
	"sync/atomic"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// VerifiedSplitSAML owns a single claimed exchange. It cannot grant membership,
// complete a flow or issue a session. Copies share the same one-use state.
type VerifiedSplitSAML struct {
	entry *verifiedSplitEntry
}

// SplitSAMLObservation is a read-only observation for comparing the signed
// identity with independent records. No authentication operation accepts it
// as input. Do not log, persist or return it to a browser.
type SplitSAMLObservation struct {
	PlatformInstanceID, FlowID  string                 `json:"-"`
	IDPTenant, IDPSubject, Name string                 `json:"-"`
	ConfigVersion               int64                  `json:"-"`
	AuthTime                    time.Time              `json:"-"`
	Claims                      []store.DirectoryClaim `json:"-"`
}

type verifiedSplitEntry struct {
	spent    atomic.Bool
	current  func(context.Context, *Federation) bool
	file     os.FileInfo
	instance string
	x        splitSAMLExchange
	claims   []store.DirectoryClaim
	problem  error // signed but incomplete, private denial path only
}

func (f *Federation) splitSAMLConfig(ctx context.Context) (store.SignInSettings, string, error) {
	if ctx == nil || ctx.Err() != nil || f == nil || f.Service == nil || !f.Service.PlatformOnly() ||
		f.Service.Clock == nil || f.Service.Audit == nil || f.Service.DB == nil || f.db() == nil || f.RedirectURI == "" {
		return store.SignInSettings{}, "", store.ErrConflict
	}
	id, _, err := store.GetInstance(ctx, f.db())
	if err != nil || !samlInternalID(id, "inst_") {
		return store.SignInSettings{}, "", store.ErrConflict
	}
	cfg, err := f.Settings(ctx)
	if err != nil || ValidateSplitSAMLSettings(cfg, f.RedirectURI, f.Service.Clock) != nil {
		return store.SignInSettings{}, "", store.ErrConflict
	}
	return cfg, id, nil
}

// StartSplitSAML requests a fresh interactive assertion even for ordinary
// sign-in. It is only for a separately configured active platform.
func (f *Federation) StartSplitSAML(ctx context.Context) (Departure, error) {
	cfg, id, err := f.splitSAMLConfig(ctx)
	if err != nil {
		return Departure{}, store.ErrConflict
	}
	return f.departWithSAMLPolicy(ctx, cfg, store.SignInFlow{Purpose: PurposeSignIn}, id)
}

func splitDepartureReady(ctx context.Context, tx *sql.Tx, cfg store.SignInSettings, id string) bool {
	current, err := signInSettings(ctx, tx)
	return err == nil && reflect.DeepEqual(current, cfg) && samlTargetPlatform(ctx, tx, id, false)
}

// An ordinary SSO response cannot be substituted for an interactive request.
func splitRequestID(cookie, state, instance string) string {
	return "_" + derive(cookie, "split-saml:"+instance+":"+state)
}

// Keep ordinary Complete and the offline guest flows from claiming this
// exchange even if the caller routes a response to the wrong verifier.
func splitBrowserBinding(cookie, state, instance string) string {
	return hex.EncodeToString(deriveBytes(cookie, "split-browser:"+instance+":"+state))
}

// VerifySplitSAML verifies the signed response before claiming a single
// pending browser flow. No account lookup, admission or role decision occurs.
// The caller must fence installation replacement throughout verification and
// consumption. On an uncertain commit inspect the flow, never call Complete.
func (f *Federation) VerifySplitSAML(ctx context.Context, in Callback) (VerifiedSplitSAML, error) {
	return f.verifySplitSAML(ctx, in, nil)
}

func (f *Federation) verifySplitSAML(ctx context.Context, in Callback, denial *SplitSAMLSignInPlan) (VerifiedSplitSAML, error) {
	var none VerifiedSplitSAML
	if ctx == nil || ctx.Done() == nil || !reflect.ValueOf(ctx).Comparable() ||
		in.State == "" || len(in.State) > 128 || in.Cookie == "" || len(in.Cookie) > 128 ||
		in.SAMLResponse == "" || in.Error != "" || in.Code != "" || in.Description != "" {
		return none, store.ErrConflict
	}
	cfg, id, err := f.splitSAMLConfig(ctx)
	if err != nil {
		return none, store.ErrConflict
	}
	s, acs := f.Service, f.RedirectURI
	db, writer, clk := s.DB, s.Audit, s.Clock
	pin, err := os.Lstat(db.Path())
	if err != nil || !pin.Mode().IsRegular() || !reflect.ValueOf(clk).Comparable() {
		return none, store.ErrConflict
	}
	flow, err := store.GetSignInFlowByState(ctx, db.SQL(), digest(in.State))
	credential, _ := activeCredential(cfg)
	start := clk.Now()
	if err != nil || flow.Purpose != PurposeSignIn || flow.State != store.FlowPending ||
		flow.ConfigVersion != cfg.Version || flow.CredentialID != credential || start.Before(flow.Created) || !start.Before(flow.Expires) ||
		subtle.ConstantTimeCompare([]byte(flow.BindingHash), []byte(splitBrowserBinding(in.Cookie, in.State, id))) != 1 {
		return none, store.ErrConflict
	}
	who, err := f.saml(cfg).Verify(ctx, in.SAMLResponse, splitRequestID(in.Cookie, in.State, id), flow.Created, true)
	if err != nil || who.AuthTime.Before(flow.Created) || who.AuthTime.After(clk.Now()) {
		return none, store.ErrConflict
	}
	facts := checkedSAMLFacts(who)
	if facts.problem != nil && denial == nil {
		return none, store.ErrConflict
	}
	entry := &verifiedSplitEntry{file: pin, instance: id, x: splitSAMLExchange{cfg, flow, who}, claims: facts.claims, problem: facts.problem}
	entry.current = func(c context.Context, owner *Federation) bool {
		now := clk.Now()
		return c == ctx && c.Err() == nil && owner == f && f.Service == s && f.RedirectURI == acs &&
			s.PlatformOnly() && s.DB == db && s.Clock == clk && s.Audit == writer && viewerFile(db.Path(), pin) &&
			!now.Before(start) && !now.Before(who.AuthTime) && now.Before(flow.Expires)
	}
	if err := db.Tx(ctx, func(tx *sql.Tx) error {
		var before, after int64
		if !entry.current(ctx, f) || !samlTargetPlatform(ctx, tx, id, false) ||
			!entry.matches(ctx, tx, store.FlowPending) || tx.QueryRowContext(ctx, "SELECT total_changes()").Scan(&before) != nil {
			return store.ErrConflict
		}
		claimTime := clk.Now()
		if claimTime.Before(start) || claimTime.Before(who.AuthTime) {
			return store.ErrConflict
		}
		start = claimTime
		claimed, err := store.ClaimSignInFlow(ctx, tx, flow.ID, claimTime)
		if err != nil || !claimed || tx.QueryRowContext(ctx, "SELECT total_changes()").Scan(&after) != nil || after != before+1 ||
			!entry.matches(ctx, tx, store.FlowExchanging) || s.checkPlatformSAML(ctx, tx, cfg, flow, who) != nil || !entry.current(ctx, f) {
			return store.ErrConflict
		}
		return nil
	}); err != nil || !entry.current(ctx, f) {
		return none, store.ErrConflict
	}
	return VerifiedSplitSAML{entry}, nil
}

// Other browsers may sign in concurrently. Only this flow may match any of
// the three identifiers. Keep the same raw row checks as the offline path.
func (e *verifiedSplitEntry) matches(ctx context.Context, tx *sql.Tx, state string) bool {
	x := e.x
	cfg, err := signInSettings(ctx, tx)
	if err != nil || !reflect.DeepEqual(cfg, x.cfg) || !viewerFileTx(ctx, tx, e.file) {
		return false
	}
	const query = `SELECT count(*) FROM main.sign_in_flows WHERE purpose=?4
		AND (SELECT count(*) FROM main.sign_in_flows WHERE CAST(id AS TEXT)=?1
			OR CAST(state_hash AS TEXT)=?2 OR CAST(binding_hash AS TEXT)=?3)=1`
	var count int
	var signed sql.NullInt64
	if state == store.FlowUsed {
		signed = store.NullMs(x.who.AuthTime)
	}
	return tx.QueryRowContext(ctx, query, x.flow.ID, x.flow.StateHash, x.flow.BindingHash, x.flow.Purpose).Scan(&count) == nil &&
		count > 0 && exactSAMLRow(ctx, tx, x.flow, cfg.TenantID, state, count, signed)
}

// Consume spends all copies even on failure. Supply the original cancellable
// scope and federation and transfer a fresh, independently pinned query-only
// platform handle, never a live pool. Observe may only read this snapshot.
// Its results are invalid on any error and never authorize a later write.
func (v VerifiedSplitSAML) Consume(ctx context.Context, f *Federation, open func(context.Context) (*store.DB, error), observe func(*sql.Tx, SplitSAMLObservation) error) error {
	e := v.entry
	if e == nil || e.spent.Swap(true) || e.problem != nil || open == nil || observe == nil || !e.current(ctx, f) {
		return store.ErrConflict
	}
	x := e.x
	p := SAMLGuestPlan{PlatformInstanceID: e.instance, OpenPlatformReader: open}
	err := p.readPlatform(ctx, f.Service, func(tx *sql.Tx) error {
		if !e.current(ctx, f) || !e.matches(ctx, tx, store.FlowExchanging) ||
			f.Service.checkPlatformSAML(ctx, tx, x.cfg, x.flow, x.who) != nil ||
			ValidateSplitSAMLSettings(x.cfg, f.RedirectURI, f.Service.Clock) != nil {
			return store.ErrConflict
		}
		o := SplitSAMLObservation{PlatformInstanceID: e.instance, FlowID: x.flow.ID, ConfigVersion: x.cfg.Version,
			IDPTenant: x.who.Tenant, IDPSubject: x.who.Subject, Name: x.who.Name,
			AuthTime: x.who.AuthTime, Claims: slices.Clone(e.claims)}
		return observe(tx, o)
	})
	if err != nil || !e.current(ctx, f) {
		return store.ErrConflict
	}
	return nil
}
