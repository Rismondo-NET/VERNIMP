package app

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestSplitPreviewAnchorCapacity(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := newSeededSite(t)
	s.mustInit()
	db, err := store.OpenExisting(ctx, s.cfg.Database)
	splitCheck(t, err)
	defer func() { splitCheck(t, db.Close()) }()
	src := splitPreviewSource{path: db.Path(), keys: &keystore.Keystore{Clock: s.clk}}
	journal := audit.New(db, s.clk)
	// A valid long prefix can fit the first append and still strand the
	// installation after a later commit. Exercise real hashes in one Tx.
	splitCheck(t, db.Tx(ctx, func(tx *sql.Tx) error {
		var raw bytes.Buffer
		for raw.Len() < splitAnchorLimit-160 {
			if err := journal.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "test.capacity", ObjectType: "instance", Outcome: "ok"}); err != nil {
				return err
			}
			var seq int64
			var hash string
			if err := tx.QueryRowContext(ctx, "SELECT seq,hash FROM main.audit_log ORDER BY seq DESC LIMIT 1").Scan(&seq, &hash); err != nil {
				return err
			}
			fmt.Fprintf(&raw, "%d %s %d\n", seq, hash, s.clk.Now().Unix())
		}
		head, err := splitSnapshotHead(ctx, tx)
		if err != nil {
			return err
		}
		write := func(data []byte) { splitCheck(t, os.WriteFile(src.path+".audit-anchor", data, 0600)) }
		write(raw.Bytes())
		pin, err := pinSplitAnchor(ctx, tx, src.path)
		if err != nil || pin.seq != head.Seq || pin.hash != head.Hash || src.anchorAt(ctx, tx, head) {
			return errors.New("long verified anchor must fail before admission")
		}
		// Omit the earliest sampled checkpoints only in this synthetic file.
		short := raw.Bytes()
		for len(short) > splitAnchorLimit-splitAnchorReserve {
			short = short[bytes.IndexByte(short, '\n')+1:]
		}
		write(short)
		if !src.anchorAt(ctx, tx, head) {
			return errors.New("anchor with space refused")
		}
		i := bytes.IndexByte(short, ' ') + 1
		if short[i] == 'a' {
			short[i] = 'b'
		} else {
			short[i] = 'a'
		}
		write(short)
		if src.anchorAt(ctx, tx, head) {
			return errors.New("accepted an altered intermediate checkpoint")
		}
		return nil
	}))
}

func TestSplitPreviewRechecksAccess(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := newSeededSite(t)
	token := tokenLine.FindStringSubmatch(s.mustInit())[1]
	a := s.open()
	admin, err := a.Auth.Bootstrap(ctx, vault.SecretString(token), "admin", vault.SecretString(store.NewID("test")))
	splitCheck(t, err)
	other, err := a.Auth.CreateUser(ctx, admin.ID, "other", vault.SecretString(store.NewID("test")), authz.Admin)
	splitCheck(t, err)
	id, _, err := store.GetInstance(ctx, a.DB.SQL())
	splitCheck(t, err)
	splitCheck(t, a.Close())
	path := s.cfg.Database
	lock, err := instancelock.AcquireOffline(path+".lock", nil)
	splitCheck(t, err)
	defer func() { splitCheck(t, lock.Release()) }()
	ring, err := vault.Load(s.cfg.KEKFile, 1)
	splitCheck(t, err)
	defer ring.Zero()
	db, err := store.OpenReadOnly(ctx, path)
	splitCheck(t, err)
	defer func() { splitCheck(t, db.Close()) }()
	source := splitPreviewSource{path: path, installation: id, version: "0.1.37", keys: &keystore.Keystore{Vault: ring, Clock: s.clk}}
	var p splitrecovery.Plan
	var proof vault.Secret
	splitCheck(t, db.Tx(ctx, func(tx *sql.Tx) error {
		var e error
		p, proof, e = source.preview(ctx, tx, admin.ID, "Default", s.clk.Now().Add(time.Minute))
		return e
	}))
	defer proof.Zero()
	check := func(plan splitrecovery.Plan, actor string, valid bool) {
		t.Helper()
		err := db.Tx(ctx, func(tx *sql.Tx) error { return source.check(ctx, tx, plan, actor, proof) })
		if (valid && err != nil) || (!valid && !errors.Is(err, tenancy.ErrUnavailable)) {
			t.Fatal("unexpected preview decision")
		}
	}
	check(p, admin.ID, true)
	check(p, other.ID, false)
	changed := p
	changed.TenantName = "Different"
	check(changed, admin.ID, false)
	writer, err := store.OpenExisting(ctx, path)
	splitCheck(t, err)
	defer func() { splitCheck(t, writer.Close()) }()
	checkWriter := func(handle *store.DB, plan splitrecovery.Plan, valid bool) {
		t.Helper()
		err := handle.Tx(ctx, func(tx *sql.Tx) error { return source.checkWriter(ctx, tx, plan, admin.ID, proof) })
		if (valid && err != nil) || (!valid && !errors.Is(err, tenancy.ErrUnavailable)) {
			t.Fatal("unexpected writer preview decision")
		}
	}
	testAdmissionEvents(t, writer, audit.New(writer, s.clk), p)
	checkWriter(db, p, false)
	checkWriter(writer, p, true)
	checkWriter(writer, changed, false)
	// A terminal attempt still belongs to recovery. Its approval alone
	// must not affect preview or admission. Neither insert moves the head.
	at, previous := store.Ms(s.clk.Now()), store.NewID("apv")
	_, err = writer.SQL().ExecContext(ctx, `INSERT INTO main.approvals
		(id,kind,state,created_by,created_ms,expires_ms,used_ms,used_by)
		VALUES (?,'single_use','used',?,?,?,?,?)`, previous, admin.ID, at, at+1, at, admin.ID)
	splitCheck(t, err)
	check(p, admin.ID, true)
	checkWriter(writer, p, true)
	_, err = writer.SQL().ExecContext(ctx, `INSERT INTO main.split_attempts
		(attempt_id,installation_id,approval_id,order_body,order_tag,phase,phase_tag,admitted_ms,changed_ms,revision)
		VALUES (?,?,?,zeroblob(1),zeroblob(32),'completed',zeroblob(32),?,?,1)`,
		store.NewID("split"), id, previous, at, at)
	splitCheck(t, err)
	checkWriter(writer, p, false)
	check(p, admin.ID, false)
	_, err = writer.SQL().ExecContext(ctx, "DELETE FROM main.split_attempts WHERE approval_id=?", previous)
	splitCheck(t, err)
	_, err = writer.SQL().ExecContext(ctx, "DELETE FROM main.approvals WHERE id=?", previous)
	splitCheck(t, err)
	check(p, admin.ID, true)
	checkWriter(writer, p, true)
	digest, err := p.Digest()
	splitCheck(t, err)
	issuer := &approval.Service{DB: writer, Clock: s.clk, Audit: audit.New(writer, s.clk)}
	stop := errors.New("rollback before register")
	var bound context.Context
	var body []byte
	var tag vault.Secret
	defer func() { tag.Zero() }()
	var expected approval.SplitOrderRef
	calls := 0
	err = writer.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := source.admitTx(ctx, tx, issuer, p, admin.ID, proof); !errors.Is(err, tenancy.ErrUnavailable) {
			return errors.New("accepted preview without confirmation")
		}
		confirmedAt := s.clk.Now()
		bound = approval.WithSplitConfirmation(ctx, authn.Confirmation{Method: "password", At: confirmedAt}, admin.ID, approval.PurposeSplitConfirmation, digest,
			func(_ context.Context, q store.Querier) (string, error) {
				calls++
				if q != tx {
					return "", errors.New("different transaction")
				}
				return admin.ID, nil
			})
		s.clk.Advance(time.Second)
		admission, err := source.admitTx(bound, tx, issuer, p, admin.ID, proof)
		if err != nil {
			return err
		}
		head, err := splitSnapshotHead(ctx, tx)
		if err != nil || calls != 1 || p.CheckIntent(admission.Intent, digest, head) != nil || approval.CheckSpentSplit(ctx, tx, admission.Spent) != nil {
			return errors.New("incomplete admission")
		}
		if admission.AuthenticatedMS != store.Ms(confirmedAt) || admission.AuthenticatedMS >= admission.Spent.CreatedMS ||
			approval.CheckSplitHistory(ctx, tx, admission.Spent, admission.AuthenticatedMS) != nil {
			return errors.New("lost original confirmation time")
		}
		if i, err := splitAdmissionIntent(ctx, tx, admission.Spent, admission.Spent.CreatedMS); !errors.Is(err, tenancy.ErrUnavailable) || i != (splitrecovery.Intent{}) {
			return errors.New("approval creation substituted for confirmation")
		}
		expected = approval.SplitOrderRef{IntentRef: p.IntentRef, Digest: digest, ChainHead: head}
		body, tag, err = approval.SealSplitOrder(ring, admission)
		if err != nil {
			return err
		}
		if got, err := readSplitAdmission(ctx, tx, ring, expected, body, tag); err != nil || got != admission {
			return errors.New("order did not match admission")
		}
		return stop
	})
	if !errors.Is(err, stop) {
		t.Fatalf("admission stopped before register boundary: %v", err)
	}
	splitCheck(t, db.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := approval.OpenSplitOrder(ring, expected, body, tag); err != nil {
			return errors.New("lost intact order fixture")
		}
		if got, err := readSplitAdmission(ctx, tx, ring, expected, body, tag); !errors.Is(err, tenancy.ErrUnavailable) || got != (approval.SplitOrder{}) {
			return errors.New("intact order substituted for committed history")
		}
		return nil
	}))
	var rows int
	splitCheck(t, writer.SQL().QueryRowContext(ctx, `SELECT count(*) FROM approvals WHERE id=?`, p.ApprovalID).Scan(&rows))
	if head, err := issuer.Audit.Head(ctx); err != nil || head != p.H0 || rows != 0 {
		t.Fatal("admission survived rollback")
	}
	err = writer.Tx(ctx, func(tx *sql.Tx) error {
		_, err := source.admitTx(bound, tx, issuer, p, admin.ID, proof)
		if err == nil {
			return errors.New("confirmation was reusable")
		}
		return err
	})
	if !errors.Is(err, tenancy.ErrUnavailable) || calls != 1 {
		t.Fatal("unexpected confirmation reuse result")
	}
	setRole := func(role string) {
		t.Helper()
		_, err := writer.SQL().ExecContext(ctx, `UPDATE users SET role=? WHERE id=?`, role, other.ID)
		splitCheck(t, err)
		head, err := audit.New(writer, s.clk).Head(ctx)
		splitCheck(t, err)
		if head != p.H0 {
			t.Fatal("fixture changed audit head")
		}
	}
	setRole("viewer")
	checkWriter(writer, p, false)
	check(p, admin.ID, false)
	setRole("admin")
	checkWriter(writer, p, true)
	check(p, admin.ID, true)
	splitCheck(t, audit.New(writer, s.clk).Append(ctx, audit.Event{Actor: "system", Action: "fixture.later", ObjectType: "instance", ObjectID: id}))
	check(p, admin.ID, false)
	checkWriter(writer, p, false)
}
