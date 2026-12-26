package approval

import (
	"database/sql"
	"reflect"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/idfixture"
)

type directoryApprovals struct {
	s                 *Service
	clk               *clock.Fake
	binding           store.SplitCellDirectoryBinding
	peer              string
	singles, standing []string
	otherStanding     string
	before            []Approval
	head              audit.Head
	at                time.Time
}

func newDirectoryApprovals(t *testing.T) *directoryApprovals {
	t.Helper()
	ctx, db := t.Context(), spentDatabase(t)
	clk := clock.NewFake(store.T(1000))
	b := store.SplitCellDirectoryBinding{
		PlatformInstanceID: store.NewID("inst"), CellInstanceID: store.NewID("inst"), TenantID: store.NewID("tenant"),
		UserID: store.NewID("usr"), Source: authn.SourceDirectory,
		IDPTenant: idfixture.UUID(1), IDPSubject: idfixture.UUID(2),
	}
	f := &directoryApprovals{binding: b, peer: store.NewID("usr"), clk: clk,
		s: &Service{DB: db, Clock: clk, Audit: audit.New(db, clk)}}
	err := db.Tx(ctx, func(tx *sql.Tx) error {
		link := store.DatabaseRole{Role: "tenant", PlatformInstanceID: b.PlatformInstanceID, TenantID: b.TenantID}
		if err := store.SetDatabaseRole(ctx, tx, store.DatabaseRole{Role: "combined"}, link); err != nil {
			return err
		}
		if err := store.CreateInstance(ctx, tx, b.CellInstanceID, clk.Now()); err != nil {
			return err
		}
		for _, u := range []store.User{
			{ID: b.UserID, Username: "fixture:first", Role: "admin", Created: clk.Now(), IDPTenant: b.IDPTenant, IDPSubject: b.IDPSubject},
			{ID: f.peer, Username: "fixture:peer", Role: "admin", Created: clk.Now(), IDPTenant: b.IDPTenant, IDPSubject: idfixture.UUID(3)},
		} {
			if err := store.CreateUser(ctx, tx, u); err != nil {
				return err
			}
		}
		if err := store.CreateCAProfile(ctx, tx, store.CAProfile{ID: "ca", Name: "Fixture CA", Environment: store.EnvLab,
			DirectoryURL: "https://ca.example.test/directory", Created: clk.Now()}); err != nil {
			return err
		}
		return f.seedApprovals(t, tx)
	})
	if err != nil {
		t.Fatal("could not seed linked tenant approvals")
	}
	f.before, err = Recent(ctx, db.SQL(), 100)
	if err != nil || len(f.before) != 12 {
		t.Fatal("incomplete approval matrix")
	}
	f.head, err = f.s.Audit.Head(ctx)
	if err != nil || f.head.Rows != len(f.before) {
		t.Fatal("invalid initial approval journal")
	}
	clk.Advance(f.at.Sub(clk.Now()))
	return f
}

// Draft against real lab certificate records. Only historical states and prior
// takeovers are fixture data; this does not exercise confirmation or issuance.
func (f *directoryApprovals) seedApprovals(t *testing.T, tx *sql.Tx) error {
	t.Helper()
	ctx, id := t.Context(), f.binding.UserID
	boundary := f.clk.Now().Add(time.Minute)
	f.at = boundary
	for _, name := range []string{"own", "taken", "handed", "changed", "ended"} {
		if err := store.CreateCertificate(ctx, tx, store.Certificate{ID: name, Name: name, Names: []string{name + ".example.test"},
			Environment: store.EnvLab, CAProfileID: "ca", KeyPolicy: "ecdsa-p256", Created: f.clk.Now()}); err != nil {
			return err
		}
	}
	add := func(creator, confirmer string, in CreateInput) string {
		t.Helper()
		f.clk.Advance(time.Millisecond)
		a, err := f.s.draft(ctx, tx, creator, in)
		if err != nil {
			t.Fatal("synthetic approval draft refused")
		}
		a.standing.ConfirmedBy = confirmer
		if err := f.s.insert(ctx, tx, a, noCAPolicy); err != nil {
			t.Fatal("synthetic approval insert refused")
		}
		return a.ID
	}
	renewal := func(cert, creator, confirmer string, end time.Time) string {
		return add(creator, confirmer, CreateInput{Kind: Standing, CertificateID: cert, Actions: []string{ActionRenew}, End: end})
	}
	f.standing = []string{renewal("own", id, "", time.Time{}), renewal("taken", f.peer, id, boundary.Add(24*time.Hour))}
	f.otherStanding = renewal("handed", id, f.peer, time.Time{})
	renewal("changed", id, "", time.Time{})
	renewal("ended", id, "", boundary)
	single := func(creator, cert string) string {
		sc := Scope{Action: ActionForceRenew, Certificate: cert}
		return add(creator, "", CreateInput{Kind: SingleUse, Action: sc.Action, Objects: sc.Named()})
	}
	f.singles = []string{single(id, "own"), single(id, "taken")}
	single(f.peer, "own")
	used, revoked := single(id, "handed"), single(id, "handed")
	expired, replaced := single(id, "changed"), single(id, "own")
	if _, err := tx.ExecContext(ctx, `UPDATE certificates SET name='changed-scope' WHERE id='changed'`); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE approvals SET
		state=CASE id WHEN ?1 THEN 'used' WHEN ?2 THEN 'revoked' ELSE state END,
		used_ms=CASE WHEN id=?1 THEN ?5 END, used_by=CASE WHEN id=?1 THEN 'fixture-job' ELSE '' END,
		revoked_ms=CASE WHEN id=?2 THEN ?5 END, revoked_by=CASE WHEN id=?2 THEN ?6 ELSE '' END,
		expires_ms=CASE WHEN id=?3 THEN ?7 ELSE expires_ms END,
		superseded_by=CASE WHEN id=?4 THEN ?8 ELSE '' END WHERE id IN (?1,?2,?3,?4)`,
		used, revoked, expired, replaced, store.Ms(f.clk.Now()), id, store.Ms(boundary), f.singles[0])
	return err
}

func (f *directoryApprovals) requireAdmin(t *testing.T, tx *sql.Tx, disabled bool) {
	t.Helper()
	got, err := store.LookupSplitCellDirectory(t.Context(), tx, f.binding, authn.SourceDirectory)
	if err != nil || got != (store.SplitCellDirectoryProjection{State: store.SplitCellDirectoryPresent, UserRole: "admin", Disabled: disabled}) {
		t.Fatal("unexpected external tenant projection")
	}
}

// Compare every decoded grant, including its original scope and confirmer.
func (f *directoryApprovals) checkGrants(t *testing.T, q store.Querier, revoked bool) {
	t.Helper()
	got, err := Recent(t.Context(), q, 100)
	if err != nil || len(got) != len(f.before) {
		t.Fatal("approval inventory changed")
	}
	for i, want := range f.before {
		if revoked && (want.ID == f.singles[0] || want.ID == f.singles[1]) {
			want.State, want.RevokedBy, want.Revoked = StateRevoked, f.peer, f.at
		}
		if !reflect.DeepEqual(got[i], want) {
			t.Fatalf("unexpected change in approval row %d", i)
		}
	}
	for cert, want := range map[string]string{"own": f.standing[0], "taken": f.standing[1], "handed": f.otherStanding, "changed": "", "ended": ""} {
		list, err := f.s.StandingFor(t.Context(), q, cert)
		if err != nil || (want == "" && len(list) != 0) || (want != "" && (len(list) != 1 || list[0].ID != want ||
			!list[0].CoversAt(Scope{Action: ActionRenew, Certificate: cert, CAProfile: "ca"}, f.clk.Now()))) {
			t.Fatal("unexpected renewal coverage")
		}
	}
}
